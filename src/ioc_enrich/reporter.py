"""Reporter — format and emit EnrichmentResults as rich table or JSON.

Security note: API keys must never appear in any output path.
Source error details may include status codes and field names but never
API responses that could echo a key value.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from rich.console import Console
from rich.table import Table

from ioc_enrich.models import EnrichmentResult, SourceResult, Verdict

# Verdict → rich color style
_VERDICT_STYLES: dict[Verdict, str] = {
    Verdict.MALICIOUS: "bold red",
    Verdict.SUSPICIOUS: "yellow",
    Verdict.CLEAN: "green",
    Verdict.UNKNOWN: "dim",
    Verdict.ERROR: "dim red",
}


def _verdict_display(verdict: Verdict) -> str:
    style = _VERDICT_STYLES[verdict]
    return f"[{style}]{verdict.value.upper()}[/{style}]"


def _source_cell(source_result: SourceResult | None) -> str:
    if source_result is None:
        return "[dim]—[/dim]"
    v = source_result.verdict
    style = _VERDICT_STYLES[v]
    text = v.value.upper()
    if source_result.score is not None:
        text += f" ({source_result.score:.0f})"
    return f"[{style}]{text}[/{style}]"


def report_table(
    results: list[EnrichmentResult],
    enabled_sources: list[str],
    output_format: str,
    disabled_sources: dict[str, str] | None = None,
) -> None:
    """Format and emit enrichment results.

    Args:
        results: List of EnrichmentResult to display.
        enabled_sources: Names of sources that were enabled for this run.
        output_format: "table" for rich terminal table, "json" for JSON array.
        disabled_sources: Optional dict of {source_name: reason} for disabled sources.
    """
    if output_format == "json":
        _emit_json(results, enabled_sources)
    else:
        _emit_table(results, enabled_sources, disabled_sources or {})


def report_single(
    result: EnrichmentResult,
    enabled_sources: list[str],
    output_format: str,
) -> None:
    """Convenience wrapper for a single EnrichmentResult."""
    report_table([result], enabled_sources=enabled_sources, output_format=output_format)


def _emit_table(
    results: list[EnrichmentResult],
    enabled_sources: list[str],
    disabled_sources: dict[str, str],
) -> None:
    """Render a rich terminal table."""
    console = Console()

    table = Table(
        title="IOC Enrichment Results",
        show_header=True,
        header_style="bold cyan",
    )

    table.add_column("IOC", style="white", no_wrap=True)
    table.add_column("Type", style="cyan")
    table.add_column("Verdict", no_wrap=True)

    for source_name in enabled_sources:
        table.add_column(source_name, no_wrap=True)

    table.add_column("Enriched At", style="dim")

    if not results:
        console.print(table)
        _print_source_footer(console, enabled_sources, disabled_sources)
        return

    for result in results:
        # Build per-source lookup
        source_map: dict[str, SourceResult] = {r.source: r for r in result.sources}

        row: list[str] = [
            result.ioc,
            result.ioc_type.value,
            _verdict_display(result.aggregate_verdict),
        ]
        for source_name in enabled_sources:
            row.append(_source_cell(source_map.get(source_name)))
        row.append(result.enriched_at.strftime("%Y-%m-%d %H:%M:%S UTC"))
        table.add_row(*row)

    console.print(table)
    _print_source_footer(console, enabled_sources, disabled_sources)


def _print_source_footer(
    console: Console,
    enabled_sources: list[str],
    disabled_sources: dict[str, str],
) -> None:
    enabled_str = ", ".join(enabled_sources) if enabled_sources else "(none)"
    console.print(f"\n[dim]Enabled sources:[/dim] {enabled_str}")

    if disabled_sources:
        for source_name, reason in disabled_sources.items():
            console.print(f"[dim]  ✗ {source_name}:[/dim] {reason}")


def _emit_json(results: list[EnrichmentResult], enabled_sources: list[str]) -> None:
    """Emit results as a JSON array to stdout."""
    output: list[dict[str, Any]] = []
    for result in results:
        entry: dict[str, Any] = {
            "ioc": result.ioc,
            "ioc_type": result.ioc_type.value,
            "aggregate_verdict": result.aggregate_verdict.value,
            "sources": [
                {
                    "source": r.source,
                    "verdict": r.verdict.value,
                    "score": r.score,
                    "detail": r.detail,
                    "cached": r.cached,
                }
                for r in result.sources
            ],
            "enabled_sources": enabled_sources,
            "enriched_at": result.enriched_at.isoformat(),
        }
        output.append(entry)

    print(json.dumps(output, indent=2), file=sys.stdout)
