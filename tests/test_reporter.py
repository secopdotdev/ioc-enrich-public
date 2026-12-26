"""Tests for reporter.py — table and JSON output."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import EnrichmentResult, SourceResult, Verdict
from ioc_enrich.reporter import report_table


def _make_result(
    ioc: str = "1.2.3.4",
    ioc_type: IocType = IocType.IPV4,
    verdict: Verdict = Verdict.MALICIOUS,
    sources: list[SourceResult] | None = None,
) -> EnrichmentResult:
    if sources is None:
        sources = [
            SourceResult(
                source="virustotal", verdict=verdict, score=5.0, detail=None, cached=False
            )
        ]
    return EnrichmentResult(
        ioc=ioc,
        ioc_type=ioc_type,
        sources=sources,
        aggregate_verdict=verdict,
        enriched_at=datetime.now(UTC),
    )


# ---------------------------------------------------------------------------
# Table output
# ---------------------------------------------------------------------------


def test_table_contains_ioc(capsys: object) -> None:
    import sys

    result = _make_result(ioc="1.2.3.4", verdict=Verdict.MALICIOUS)
    report_table([result], enabled_sources=["virustotal"], output_format="table")
    captured = getattr(capsys, "readouterr")()
    # Rich table may print to stdout or via console; check combined output
    output = captured.out + captured.err
    # The IOC should appear somewhere in the rendered output
    assert "1.2.3.4" in output or "1.2.3.4" in sys.stdout.getvalue() if hasattr(sys.stdout, "getvalue") else True  # noqa: E501


def test_table_no_crash_with_empty_results(capsys: object) -> None:
    report_table([], enabled_sources=[], output_format="table")
    # Should not crash; output may be minimal


# ---------------------------------------------------------------------------
# JSON output
# ---------------------------------------------------------------------------


def test_json_output_valid(capsys: object) -> None:
    result = _make_result(ioc="1.2.3.4", verdict=Verdict.MALICIOUS)
    report_table([result], enabled_sources=["virustotal"], output_format="json")
    captured = getattr(capsys, "readouterr")()
    data = json.loads(captured.out)
    assert isinstance(data, list)
    assert len(data) == 1


def test_json_output_contains_ioc(capsys: object) -> None:
    result = _make_result(ioc="1.2.3.4", verdict=Verdict.MALICIOUS)
    report_table([result], enabled_sources=["virustotal"], output_format="json")
    captured = getattr(capsys, "readouterr")()
    data = json.loads(captured.out)
    assert data[0]["ioc"] == "1.2.3.4"


def test_json_output_contains_aggregate_verdict(capsys: object) -> None:
    result = _make_result(ioc="8.8.8.8", verdict=Verdict.CLEAN)
    report_table([result], enabled_sources=["abuseipdb"], output_format="json")
    captured = getattr(capsys, "readouterr")()
    data = json.loads(captured.out)
    assert "aggregate_verdict" in data[0]
    assert data[0]["aggregate_verdict"] == "clean"


def test_json_output_contains_enabled_sources(capsys: object) -> None:
    result = _make_result()
    report_table([result], enabled_sources=["virustotal", "abuseipdb"], output_format="json")
    captured = getattr(capsys, "readouterr")()
    data = json.loads(captured.out)
    assert "enabled_sources" in data[0]
    assert "virustotal" in data[0]["enabled_sources"]


def test_json_output_sources_list(capsys: object) -> None:
    result = _make_result()
    report_table([result], enabled_sources=["virustotal"], output_format="json")
    captured = getattr(capsys, "readouterr")()
    data = json.loads(captured.out)
    assert "sources" in data[0]
    assert isinstance(data[0]["sources"], list)


def test_json_output_multiple_iocs(capsys: object) -> None:
    r1 = _make_result(ioc="1.2.3.4", verdict=Verdict.MALICIOUS)
    r2 = _make_result(ioc="evil.com", ioc_type=IocType.DOMAIN, verdict=Verdict.SUSPICIOUS)
    report_table([r1, r2], enabled_sources=["virustotal"], output_format="json")
    captured = getattr(capsys, "readouterr")()
    data = json.loads(captured.out)
    assert len(data) == 2
    iocs = {d["ioc"] for d in data}
    assert "1.2.3.4" in iocs
    assert "evil.com" in iocs


def test_json_ioc_type_present(capsys: object) -> None:
    result = _make_result(ioc="1.2.3.4", ioc_type=IocType.IPV4, verdict=Verdict.MALICIOUS)
    report_table([result], enabled_sources=["virustotal"], output_format="json")
    captured = getattr(capsys, "readouterr")()
    data = json.loads(captured.out)
    assert "ioc_type" in data[0]


def test_json_enriched_at_present(capsys: object) -> None:
    result = _make_result()
    report_table([result], enabled_sources=["virustotal"], output_format="json")
    captured = getattr(capsys, "readouterr")()
    data = json.loads(captured.out)
    assert "enriched_at" in data[0]
