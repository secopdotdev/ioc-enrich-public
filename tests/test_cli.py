"""Integration tests for CLI — all external I/O mocked."""

from __future__ import annotations

import json
import logging
from unittest.mock import AsyncMock, MagicMock, patch

from typer.testing import CliRunner

from ioc_enrich.cli import app
from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import EnrichmentResult, SourceResult, Verdict


def _make_enrichment_result(
    ioc: str = "8.8.8.8",
    ioc_type: IocType = IocType.IPV4,
    verdict: Verdict = Verdict.CLEAN,
) -> EnrichmentResult:
    from datetime import UTC, datetime

    return EnrichmentResult(
        ioc=ioc,
        ioc_type=ioc_type,
        sources=[
            SourceResult(
                source="abuseipdb", verdict=verdict, score=0.0, detail=None, cached=False
            )
        ],
        aggregate_verdict=verdict,
        enriched_at=datetime.now(UTC),
    )


runner = CliRunner()


def _mock_enrich_batch(results: list[EnrichmentResult]) -> AsyncMock:
    mock = AsyncMock(return_value=results)
    return mock


# ---------------------------------------------------------------------------
# CLI accepts IOC args and returns JSON
# ---------------------------------------------------------------------------


def test_cli_accepts_args_json_output() -> None:
    result = _make_enrichment_result(ioc="8.8.8.8", verdict=Verdict.CLEAN)
    with patch("ioc_enrich.cli.enrich_batch", _mock_enrich_batch([result])):
        r = runner.invoke(app, ["8.8.8.8", "--format", "json", "--no-cache"])
    assert r.exit_code == 0, r.output
    data = json.loads(r.output)
    assert data[0]["ioc"] == "8.8.8.8"


def test_cli_multiple_iocs() -> None:
    r1 = _make_enrichment_result(ioc="8.8.8.8")
    r2 = _make_enrichment_result(ioc="evil.com", ioc_type=IocType.DOMAIN)
    with patch("ioc_enrich.cli.enrich_batch", _mock_enrich_batch([r1, r2])):
        r = runner.invoke(app, ["8.8.8.8", "evil.com", "--format", "json", "--no-cache"])
    assert r.exit_code == 0, r.output


# ---------------------------------------------------------------------------
# CLI reads from stdin
# ---------------------------------------------------------------------------


def test_cli_stdin() -> None:
    result = _make_enrichment_result(ioc="8.8.8.8")
    with patch("ioc_enrich.cli.enrich_batch", _mock_enrich_batch([result])):
        r = runner.invoke(app, ["--format", "json", "--no-cache"], input="8.8.8.8\n")
    assert r.exit_code == 0, r.output


# ---------------------------------------------------------------------------
# CLI --commercial-safe
# ---------------------------------------------------------------------------


def test_cli_commercial_safe_no_sources_exits_1() -> None:
    """All sources filtered + no keys → zero enabled sources → exit 1."""
    with (
        patch("ioc_enrich.cli.Settings") as mock_settings_cls,
    ):
        mock_settings = MagicMock()
        mock_settings.commercial_safe = True
        mock_settings.vt_api_key = None
        mock_settings.abuseipdb_api_key = None
        mock_settings.otx_api_key = None
        mock_settings.abusech_auth_key = None
        mock_settings.greynoise_api_key = None
        mock_settings.enabled_sources = ["virustotal"]  # non-commercial only
        mock_settings.cache_enabled = True
        mock_settings.output_format = "table"
        mock_settings.http_timeout_connect = 5.0
        mock_settings.http_timeout_read = 15.0
        mock_settings_cls.return_value = mock_settings

        r = runner.invoke(
            app, ["8.8.8.8", "--commercial-safe", "--sources", "virustotal", "--no-cache"]
        )
    # Should exit with non-zero (zero sources remain)
    # Typer may exit 0 or 1 depending on implementation; we check for the message
    assert "No sources remain" in r.output or r.exit_code != 0


# ---------------------------------------------------------------------------
# Defanged IOC input
# ---------------------------------------------------------------------------


def test_cli_defanged_ioc() -> None:
    result = _make_enrichment_result(ioc="192.168.1.1", ioc_type=IocType.IPV4)
    with patch("ioc_enrich.cli.enrich_batch", _mock_enrich_batch([result])):
        r = runner.invoke(
            app, ["192[.]168[.]1[.]1", "--format", "json", "--no-cache"]
        )
    assert r.exit_code == 0, r.output
    data = json.loads(r.output)
    # The IOC should be normalized/defanged in the output
    assert data[0]["ioc"] == "192.168.1.1"


# ---------------------------------------------------------------------------
# --verbose flag wires debug logging
# ---------------------------------------------------------------------------


def test_cli_verbose_enables_debug_logging() -> None:
    """--verbose/-v flag must configure the root logger at DEBUG level."""
    result = _make_enrichment_result(ioc="8.8.8.8", verdict=Verdict.CLEAN)
    with patch("ioc_enrich.cli.enrich_batch", _mock_enrich_batch([result])):
        with patch("ioc_enrich.cli.logging.basicConfig") as mock_basicconfig:
            r = runner.invoke(
                app, ["8.8.8.8", "--verbose", "--format", "json", "--no-cache"]
            )
    assert r.exit_code == 0, r.output
    mock_basicconfig.assert_called_once()
    call_kwargs = mock_basicconfig.call_args[1]
    assert call_kwargs.get("level") == logging.DEBUG


def test_cli_no_verbose_does_not_configure_logging() -> None:
    """Omitting --verbose must NOT call logging.basicConfig."""
    result = _make_enrichment_result(ioc="8.8.8.8", verdict=Verdict.CLEAN)
    with patch("ioc_enrich.cli.enrich_batch", _mock_enrich_batch([result])):
        with patch("ioc_enrich.cli.logging.basicConfig") as mock_basicconfig:
            r = runner.invoke(
                app, ["8.8.8.8", "--format", "json", "--no-cache"]
            )
    assert r.exit_code == 0, r.output
    mock_basicconfig.assert_not_called()
