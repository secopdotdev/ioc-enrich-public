"""Tests for models.py — Verdict ordering, SourceResult, EnrichmentResult."""

from datetime import UTC, datetime

from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import EnrichmentResult, SourceResult, Verdict

# ---------------------------------------------------------------------------
# Verdict ordering — max() must work by severity
# ---------------------------------------------------------------------------


def test_verdict_malicious_gt_suspicious() -> None:
    assert Verdict.MALICIOUS > Verdict.SUSPICIOUS


def test_verdict_suspicious_gt_clean() -> None:
    assert Verdict.SUSPICIOUS > Verdict.CLEAN


def test_verdict_clean_gt_unknown() -> None:
    assert Verdict.CLEAN > Verdict.UNKNOWN


def test_verdict_unknown_gt_error() -> None:
    assert Verdict.UNKNOWN > Verdict.ERROR


def test_verdict_max_returns_highest() -> None:
    verdicts = [Verdict.CLEAN, Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.ERROR]
    assert max(verdicts) == Verdict.MALICIOUS


def test_verdict_max_all_same() -> None:
    assert max([Verdict.CLEAN, Verdict.CLEAN]) == Verdict.CLEAN


def test_verdict_ordering_complete() -> None:
    """Full ordering chain."""
    assert Verdict.MALICIOUS > Verdict.SUSPICIOUS > Verdict.CLEAN > Verdict.UNKNOWN > Verdict.ERROR


# ---------------------------------------------------------------------------
# SourceResult construction
# ---------------------------------------------------------------------------


def test_source_result_minimal() -> None:
    r = SourceResult(source="vt", verdict=Verdict.MALICIOUS, score=None, detail=None, cached=False)
    assert r.source == "vt"
    assert r.verdict == Verdict.MALICIOUS
    assert r.cached is False


def test_source_result_with_score() -> None:
    r = SourceResult(
        source="abuseipdb", verdict=Verdict.SUSPICIOUS, score=50.0, detail=None, cached=True
    )
    assert r.score == 50.0
    assert r.cached is True


# ---------------------------------------------------------------------------
# EnrichmentResult construction
# ---------------------------------------------------------------------------


def test_enrichment_result_construction() -> None:
    sources = [
        SourceResult(source="vt", verdict=Verdict.MALICIOUS, score=None, detail=None, cached=False),
        SourceResult(
            source="abuseipdb", verdict=Verdict.CLEAN, score=5.0, detail=None, cached=False
        ),
    ]
    result = EnrichmentResult(
        ioc="8.8.8.8",
        ioc_type=IocType.IPV4,
        sources=sources,
        aggregate_verdict=Verdict.MALICIOUS,
        enriched_at=datetime.now(UTC),
    )
    assert result.ioc == "8.8.8.8"
    assert result.ioc_type == IocType.IPV4
    assert len(result.sources) == 2
    assert result.aggregate_verdict == Verdict.MALICIOUS


def test_enrichment_result_enriched_at_is_timezone_aware() -> None:
    result = EnrichmentResult(
        ioc="evil.com",
        ioc_type=IocType.DOMAIN,
        sources=[],
        aggregate_verdict=Verdict.UNKNOWN,
        enriched_at=datetime.now(UTC),
    )
    assert result.enriched_at.tzinfo is not None
