"""CLI entry point — Typer app.

Thin wire-up layer. All logic lives in the underlying modules.
Handles IOC input from args, stdin, or --file.
"""

from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path
from typing import Annotated

import httpx
import typer
from pydantic import SecretStr

from ioc_enrich.cache import NullCache, TtlCache
from ioc_enrich.config import Settings
from ioc_enrich.fanout import enrich_batch
from ioc_enrich.ioc_detector import IocType, parse_ioc
from ioc_enrich.models import EnrichmentResult
from ioc_enrich.reporter import report_table
from ioc_enrich.sources.abuseipdb import AbuseIPDBEnricher
from ioc_enrich.sources.base import Source
from ioc_enrich.sources.malwarebazaar import MalwareBazaarEnricher
from ioc_enrich.sources.otx import OTXEnricher
from ioc_enrich.sources.shodan_internetdb import ShodanInternetDBEnricher
from ioc_enrich.sources.threatfox import ThreatFoxEnricher
from ioc_enrich.sources.urlhaus import URLhausEnricher
from ioc_enrich.sources.virustotal import VirusTotalEnricher

app = typer.Typer(
    name="ioc-enrich",
    help="Multi-source IOC enrichment CLI. Fan out to free threat-intel APIs in parallel.",
    add_completion=False,
)



def _reveal(value: SecretStr | None) -> str | None:
    return value.get_secret_value() if value else None

@app.command()
def enrich(
    iocs: Annotated[
        list[str],
        typer.Argument(help="One or more IOCs to enrich. If none given, reads from stdin."),
    ] = [],  # noqa: B006
    file: Annotated[
        Path | None,
        typer.Option("--file", "-f", help="Read IOCs from file (one per line)."),
    ] = None,
    sources_opt: Annotated[
        str | None,
        typer.Option(
            "--sources", help="Comma-separated source names to use (overrides config)."
        ),
    ] = None,
    commercial_safe: Annotated[
        bool | None,
        typer.Option(
            "--commercial-safe/--no-commercial-safe",
            help="Disable non-commercial sources.",
        ),
    ] = None,
    format_opt: Annotated[
        str | None,
        typer.Option("--format", help="Output format: table or json."),
    ] = None,
    no_cache: Annotated[
        bool,
        typer.Option("--no-cache", help="Disable TTL cache for this run."),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Show DEBUG-level source traces."),
    ] = False,
) -> None:
    """Enrich IOCs against multiple free threat-intel sources in parallel."""
    if verbose:
        logging.basicConfig(
            level=logging.DEBUG,
            format="%(levelname)s %(name)s: %(message)s",
            stream=sys.stderr,
        )

    settings = Settings()

    # Apply CLI overrides
    effective_commercial_safe = (
        commercial_safe if commercial_safe is not None else settings.commercial_safe
    )
    effective_format = format_opt if format_opt is not None else settings.output_format
    enabled_source_names: list[str] | None = (
        [s.strip() for s in sources_opt.split(",") if s.strip()]
        if sources_opt is not None
        else settings.enabled_sources
    )

    # Collect raw IOC strings
    raw_iocs: list[str] = []
    if iocs:
        raw_iocs.extend(iocs)
    if file is not None:
        try:
            raw_iocs.extend(file.read_text(encoding="utf-8").splitlines())
        except OSError as exc:
            typer.echo(f"[ERROR] Cannot read file {file}: {exc}", err=True)
            raise typer.Exit(1) from exc
    if not raw_iocs and not sys.stdin.isatty():
        raw_iocs.extend(line.strip() for line in sys.stdin if line.strip())

    if not raw_iocs:
        typer.echo("No IOCs provided. Pass IOCs as arguments or pipe via stdin.", err=True)
        raise typer.Exit(1)

    # Defang + classify; deduplicate
    parsed: list[tuple[str, IocType]] = []
    seen: set[tuple[str, IocType]] = set()
    for raw in raw_iocs:
        ioc, ioc_type = parse_ioc(raw.strip())
        key = (ioc, ioc_type)
        if key not in seen:
            seen.add(key)
            parsed.append(key)

    # Build HTTP client
    timeout = httpx.Timeout(
        connect=settings.http_timeout_connect,
        read=settings.http_timeout_read,
        write=5.0,
        pool=5.0,
    )
    http_client = httpx.AsyncClient(
        timeout=timeout,
        headers={"User-Agent": "ioc-enrich/0.1.0"},
    )

    # Build source registry
    all_sources: list[Source] = [
        VirusTotalEnricher(
            api_key=_reveal(settings.vt_api_key),
            http_client=http_client,
        ),
        AbuseIPDBEnricher(
            api_key=_reveal(settings.abuseipdb_api_key),
            http_client=http_client,
        ),
        OTXEnricher(
            api_key=_reveal(settings.otx_api_key),
            http_client=http_client,
        ),
        ThreatFoxEnricher(
            auth_key=_reveal(settings.abusech_auth_key),
            http_client=http_client,
        ),
        MalwareBazaarEnricher(
            auth_key=_reveal(settings.abusech_auth_key),
            http_client=http_client,
        ),
        URLhausEnricher(
            auth_key=_reveal(settings.abusech_auth_key),
            http_client=http_client,
        ),
        ShodanInternetDBEnricher(http_client=http_client),
    ]

    # Filter by enabled_sources allowlist (if specified)
    if enabled_source_names is not None:
        all_sources = [s for s in all_sources if s.name in enabled_source_names]

    # Filter commercial-safe sources before counting
    if effective_commercial_safe:
        all_sources = [s for s in all_sources if s.commercial_ok]

    if not all_sources:
        typer.echo(
            "No sources remain after filtering. "
            "Add ABUSEIPDB_API_KEY, OTX_API_KEY, or ABUSECH_AUTH_KEY "
            "and ensure they are not excluded by --sources or --commercial-safe.",
            err=True,
        )
        # Also print to stdout so tests can catch it
        typer.echo(
            "No sources remain after --commercial-safe filter; "
            "add ABUSEIPDB_API_KEY, OTX_API_KEY, or ABUSECH_AUTH_KEY"
        )
        raise typer.Exit(1)

    cache = NullCache() if no_cache or not settings.cache_enabled else TtlCache()
    enabled_names = [s.name for s in all_sources]

    # Run enrichment inside a single event-loop lifetime so http_client is
    # created, used, and closed on the same loop (double asyncio.run() would
    # bind aclose() to a different loop than the client was created on).
    async def _run() -> list[EnrichmentResult]:
        try:
            return await enrich_batch(
                iocs=parsed,
                sources=all_sources,
                cache=cache,
                commercial_safe=effective_commercial_safe,
            )
        finally:
            await http_client.aclose()

    results = asyncio.run(_run())

    # Emit output
    report_table(
        results,
        enabled_sources=enabled_names,
        output_format=effective_format,
    )

    # Never fires: aggregate() does not return ERROR (README, Known problems)
    from ioc_enrich.models import Verdict

    any_errors = any(r.aggregate_verdict == Verdict.ERROR for r in results)
    if any_errors:
        raise typer.Exit(1)
