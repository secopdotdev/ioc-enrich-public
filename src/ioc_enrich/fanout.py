"""Async fan-out orchestrator.

Wires together asyncio.gather, TTL cache, commercial-safe filtering,
and IOC-type filtering. This is the integration layer.

asyncio.gather(return_exceptions=True) ensures one failing source never
blocks or fails the entire enrichment run — exceptions are returned as
values and converted to SourceResult(verdict=ERROR).
"""

from __future__ import annotations

import asyncio
import sys
from datetime import UTC, datetime

from ioc_enrich.aggregator import aggregate
from ioc_enrich.cache import BaseCache
from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import EnrichmentResult, SourceResult, Verdict
from ioc_enrich.sources.base import Source


async def enrich_ioc(
    ioc: str,
    ioc_type: IocType,
    sources: list[Source],
    cache: BaseCache,
    commercial_safe: bool,
) -> EnrichmentResult:
    """Enrich a single IOC against all applicable enabled sources.

    Steps:
    1. Filter sources by supported IOC type
    2. If commercial_safe: remove sources where commercial_ok is False
    3. For each remaining source: check cache; on hit skip HTTP, use cached result
    4. For cache misses: gather coroutines with return_exceptions=True
    5. Convert any Exception in results to SourceResult(verdict=ERROR)
    6. Store non-ERROR, non-UNKNOWN results in cache
    7. Compute aggregate verdict and return EnrichmentResult
    """
    # 1. Filter by supported type
    applicable = [s for s in sources if ioc_type in s.supported_types]

    # 2. Filter by commercial-safe profile
    if commercial_safe:
        filtered_out = [s for s in applicable if not s.commercial_ok]
        for source in filtered_out:
            print(
                f"[NOTICE] {source.name}: skipped (commercial_safe=True, commercial_ok=False)",
                file=sys.stderr,
            )
        applicable = [s for s in applicable if s.commercial_ok]

    # 3. Check cache; partition into hits and misses
    all_results: list[SourceResult] = []
    miss_sources: list[Source] = []

    for source in applicable:
        cached = cache.get(source.name, ioc)
        if cached is not None:
            # Return cached result with cached=True
            all_results.append(
                SourceResult(
                    source=cached.source,
                    verdict=cached.verdict,
                    score=cached.score,
                    detail=cached.detail,
                    cached=True,
                )
            )
        else:
            miss_sources.append(source)

    # 4. Fan out to cache-miss sources
    if miss_sources:
        raw_results = await asyncio.gather(
            *[s.enrich(ioc, ioc_type) for s in miss_sources],
            return_exceptions=True,
        )

        # 5. Convert exceptions → ERROR SourceResults
        for source, raw in zip(miss_sources, raw_results):
            if isinstance(raw, BaseException):
                result = SourceResult(
                    source=source.name,
                    verdict=Verdict.ERROR,
                    score=None,
                    detail=str(raw),
                    cached=False,
                )
            else:
                result = raw
            all_results.append(result)

            # 6. Store in cache (only actionable non-ERROR results)
            if result.verdict not in (Verdict.ERROR,):
                cache.put(source.name, ioc, result)

    # 7. Compute aggregate
    return EnrichmentResult(
        ioc=ioc,
        ioc_type=ioc_type,
        sources=all_results,
        aggregate_verdict=aggregate(all_results),
        enriched_at=datetime.now(UTC),
    )


async def enrich_batch(
    iocs: list[tuple[str, IocType]],
    sources: list[Source],
    cache: BaseCache,
    commercial_safe: bool,
) -> list[EnrichmentResult]:
    """Enrich a list of (ioc, ioc_type) tuples in parallel.

    Deduplicates inputs (same ioc+type pair) before processing.
    Returns one EnrichmentResult per unique (ioc, ioc_type) pair.
    """
    # Deduplicate while preserving order
    seen: set[tuple[str, IocType]] = set()
    unique_iocs: list[tuple[str, IocType]] = []
    for ioc, ioc_type in iocs:
        key = (ioc, ioc_type)
        if key not in seen:
            seen.add(key)
            unique_iocs.append(key)

    results = await asyncio.gather(
        *[
            enrich_ioc(ioc, ioc_type, sources, cache, commercial_safe)
            for ioc, ioc_type in unique_iocs
        ],
        return_exceptions=False,  # enrich_ioc never raises
    )
    return list(results)
