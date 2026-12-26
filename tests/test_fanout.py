"""Tests for fanout.py — async fan-out orchestrator."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from ioc_enrich.cache import NullCache, TtlCache
from ioc_enrich.fanout import enrich_batch, enrich_ioc
from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import SourceResult, Verdict


def _make_source(
    name: str,
    supported: frozenset[IocType],
    verdict: Verdict | Exception,
    commercial_ok: bool = True,
) -> Any:
    """Build a mock Source that returns the given verdict or raises."""
    source = MagicMock()
    source.name = name
    source.supported_types = supported
    source.commercial_ok = commercial_ok
    if isinstance(verdict, Exception):
        source.enrich = AsyncMock(side_effect=verdict)
    else:
        source.enrich = AsyncMock(
            return_value=SourceResult(
                source=name, verdict=verdict, score=None, detail=None, cached=False
            )
        )
    return source


_ALL_IP_TYPES = frozenset({IocType.IPV4, IocType.IPV6})
_ALL_TYPES = frozenset(
    {IocType.IPV4, IocType.IPV6, IocType.DOMAIN, IocType.URL,
     IocType.MD5, IocType.SHA1, IocType.SHA256}
)


# ---------------------------------------------------------------------------
# Basic fan-out
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fanout_single_source_malicious() -> None:
    source = _make_source("vt", _ALL_IP_TYPES, Verdict.MALICIOUS)
    result = await enrich_ioc(
        ioc="1.2.3.4",
        ioc_type=IocType.IPV4,
        sources=[source],
        cache=NullCache(),
        commercial_safe=False,
    )
    assert result.aggregate_verdict == Verdict.MALICIOUS
    assert len(result.sources) == 1
    assert result.sources[0].source == "vt"


@pytest.mark.asyncio
async def test_fanout_two_sources_highest_wins() -> None:
    vt = _make_source("vt", _ALL_IP_TYPES, Verdict.MALICIOUS)
    abuseipdb = _make_source("abuseipdb", _ALL_IP_TYPES, Verdict.CLEAN)
    result = await enrich_ioc(
        ioc="1.2.3.4",
        ioc_type=IocType.IPV4,
        sources=[vt, abuseipdb],
        cache=NullCache(),
        commercial_safe=False,
    )
    assert result.aggregate_verdict == Verdict.MALICIOUS
    assert len(result.sources) == 2


# ---------------------------------------------------------------------------
# One dead source does not fail the run
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_one_dead_source_does_not_block_others() -> None:
    vt = _make_source("vt", _ALL_IP_TYPES, Exception("connection failed"))
    abuseipdb = _make_source("abuseipdb", _ALL_IP_TYPES, Verdict.SUSPICIOUS)
    result = await enrich_ioc(
        ioc="1.2.3.4",
        ioc_type=IocType.IPV4,
        sources=[vt, abuseipdb],
        cache=NullCache(),
        commercial_safe=False,
    )
    assert result.aggregate_verdict == Verdict.SUSPICIOUS
    source_names = {r.source for r in result.sources}
    assert "vt" in source_names
    assert "abuseipdb" in source_names
    vt_result = next(r for r in result.sources if r.source == "vt")
    assert vt_result.verdict == Verdict.ERROR


# ---------------------------------------------------------------------------
# Commercial-safe filtering
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_commercial_safe_filters_non_commercial_sources() -> None:
    vt = _make_source("vt", _ALL_IP_TYPES, Verdict.MALICIOUS, commercial_ok=False)
    shodan = _make_source(
        "shodan_internetdb", _ALL_IP_TYPES, Verdict.SUSPICIOUS, commercial_ok=False
    )
    abuseipdb = _make_source("abuseipdb", _ALL_IP_TYPES, Verdict.CLEAN, commercial_ok=True)

    result = await enrich_ioc(
        ioc="1.2.3.4",
        ioc_type=IocType.IPV4,
        sources=[vt, shodan, abuseipdb],
        cache=NullCache(),
        commercial_safe=True,
    )
    source_names = {r.source for r in result.sources}
    assert "vt" not in source_names
    assert "shodan_internetdb" not in source_names
    assert "abuseipdb" in source_names


# ---------------------------------------------------------------------------
# Type filtering — source not called for unsupported IOC types
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_source_not_called_for_unsupported_type() -> None:
    hash_only = _make_source(
        "malwarebazaar", frozenset({IocType.MD5, IocType.SHA256}), Verdict.MALICIOUS
    )
    result = await enrich_ioc(
        ioc="1.2.3.4",
        ioc_type=IocType.IPV4,
        sources=[hash_only],
        cache=NullCache(),
        commercial_safe=False,
    )
    # No sources matched IPV4 → no results
    hash_only.enrich.assert_not_called()
    assert result.aggregate_verdict == Verdict.UNKNOWN


# ---------------------------------------------------------------------------
# All sources UNKNOWN → aggregate UNKNOWN
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_all_unknown_aggregate() -> None:
    sources = [
        _make_source("vt", _ALL_IP_TYPES, Verdict.UNKNOWN),
        _make_source("abuseipdb", _ALL_IP_TYPES, Verdict.UNKNOWN),
    ]
    result = await enrich_ioc(
        ioc="1.2.3.4",
        ioc_type=IocType.IPV4,
        sources=sources,
        cache=NullCache(),
        commercial_safe=False,
    )
    assert result.aggregate_verdict == Verdict.UNKNOWN


# ---------------------------------------------------------------------------
# Cache interaction
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cache_hit_no_http_call() -> None:
    cached_result = SourceResult(
        source="vt", verdict=Verdict.MALICIOUS, score=5.0, detail=None, cached=True
    )
    cache = TtlCache()
    cache.put("vt", "1.2.3.4", cached_result)

    source = _make_source("vt", _ALL_IP_TYPES, Verdict.CLEAN)  # Would return CLEAN if called
    result = await enrich_ioc(
        ioc="1.2.3.4",
        ioc_type=IocType.IPV4,
        sources=[source],
        cache=cache,
        commercial_safe=False,
    )
    # enrich() should NOT have been called — cache hit
    source.enrich.assert_not_called()
    # The cached MALICIOUS result should be used
    assert result.aggregate_verdict == Verdict.MALICIOUS


@pytest.mark.asyncio
async def test_cache_stores_result_after_fetch() -> None:
    source = _make_source("vt", _ALL_IP_TYPES, Verdict.SUSPICIOUS)
    cache = TtlCache()
    await enrich_ioc(
        ioc="1.2.3.4",
        ioc_type=IocType.IPV4,
        sources=[source],
        cache=cache,
        commercial_safe=False,
    )
    # Result should now be in cache
    cached = cache.get("vt", "1.2.3.4")
    assert cached is not None
    assert cached.verdict == Verdict.SUSPICIOUS


@pytest.mark.asyncio
async def test_error_result_not_cached() -> None:
    source = _make_source("vt", _ALL_IP_TYPES, Verdict.ERROR)
    cache = TtlCache()
    await enrich_ioc(
        ioc="1.2.3.4",
        ioc_type=IocType.IPV4,
        sources=[source],
        cache=cache,
        commercial_safe=False,
    )
    # ERROR results should not be stored in cache
    cached = cache.get("vt", "1.2.3.4")
    assert cached is None


# ---------------------------------------------------------------------------
# Batch — deduplication
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_batch_deduplicates_iocs() -> None:
    source = _make_source("vt", _ALL_IP_TYPES, Verdict.MALICIOUS)
    results = await enrich_batch(
        iocs=[("1.2.3.4", IocType.IPV4), ("1.2.3.4", IocType.IPV4)],
        sources=[source],
        cache=NullCache(),
        commercial_safe=False,
    )
    assert len(results) == 1
    # enrich() called exactly once despite duplicate input
    source.enrich.assert_called_once()


@pytest.mark.asyncio
async def test_batch_multiple_iocs() -> None:
    source = _make_source("vt", _ALL_TYPES, Verdict.MALICIOUS)
    results = await enrich_batch(
        iocs=[("1.2.3.4", IocType.IPV4), ("evil.com", IocType.DOMAIN)],
        sources=[source],
        cache=NullCache(),
        commercial_safe=False,
    )
    assert len(results) == 2


# ---------------------------------------------------------------------------
# Enrichment result metadata
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_enrichment_result_has_ioc_and_type() -> None:
    source = _make_source("vt", _ALL_IP_TYPES, Verdict.CLEAN)
    result = await enrich_ioc(
        ioc="8.8.8.8",
        ioc_type=IocType.IPV4,
        sources=[source],
        cache=NullCache(),
        commercial_safe=False,
    )
    assert result.ioc == "8.8.8.8"
    assert result.ioc_type == IocType.IPV4
    assert result.enriched_at.tzinfo is not None  # timezone-aware UTC
