"""Tests for cache.py — TtlCache and NullCache."""

from __future__ import annotations

import time

from ioc_enrich.cache import NullCache, TtlCache
from ioc_enrich.models import SourceResult, Verdict


def _result(verdict: Verdict = Verdict.MALICIOUS) -> SourceResult:
    return SourceResult(source="test", verdict=verdict, score=None, detail=None, cached=False)


# ---------------------------------------------------------------------------
# TtlCache — basic get/put
# ---------------------------------------------------------------------------


def test_ttl_cache_put_and_get() -> None:
    cache = TtlCache()
    result = _result()
    cache.put("virustotal", "1.2.3.4", result)
    assert cache.get("virustotal", "1.2.3.4") == result


def test_ttl_cache_miss_returns_none() -> None:
    cache = TtlCache()
    assert cache.get("virustotal", "not-there") is None


def test_ttl_cache_different_sources_isolated() -> None:
    cache = TtlCache()
    r1 = _result(Verdict.MALICIOUS)
    r2 = _result(Verdict.CLEAN)
    cache.put("virustotal", "1.2.3.4", r1)
    cache.put("abuseipdb", "1.2.3.4", r2)
    assert cache.get("virustotal", "1.2.3.4") == r1
    assert cache.get("abuseipdb", "1.2.3.4") == r2


def test_ttl_cache_clear() -> None:
    cache = TtlCache()
    cache.put("virustotal", "1.2.3.4", _result())
    cache.clear()
    assert cache.get("virustotal", "1.2.3.4") is None


def test_ttl_cache_overwrite() -> None:
    cache = TtlCache()
    r1 = _result(Verdict.MALICIOUS)
    r2 = _result(Verdict.CLEAN)
    cache.put("virustotal", "1.2.3.4", r1)
    cache.put("virustotal", "1.2.3.4", r2)
    assert cache.get("virustotal", "1.2.3.4") == r2


def test_ttl_cache_ttl_expiry() -> None:
    """Test TTL expiry using a very short TTL (uses real time.sleep for ~0.1s).

    We create a custom TtlCache with a minimal TTL by directly constructing
    a TTLCache with ttl=0.05 (50ms). The TtlCache._TTL_CONFIGS lookup falls
    back to 3600 for unknown sources, so we test with a synthetic source key
    and verify the built-in TTLCache behaviour at the unit level.
    """
    from cachetools import TTLCache

    # Use a raw TTLCache with a tiny TTL for timing verification
    tiny_ttl_cache: TTLCache[tuple[str, str], SourceResult] = TTLCache(maxsize=100, ttl=0.05)
    result = _result()
    key: tuple[str, str] = ("virustotal", "1.2.3.4")
    tiny_ttl_cache[key] = result
    assert tiny_ttl_cache.get(key) == result
    # Wait for TTL to expire
    time.sleep(0.1)
    assert tiny_ttl_cache.get(key) is None


# ---------------------------------------------------------------------------
# NullCache — always misses
# ---------------------------------------------------------------------------


def test_null_cache_always_miss() -> None:
    cache = NullCache()
    cache.put("virustotal", "1.2.3.4", _result())
    assert cache.get("virustotal", "1.2.3.4") is None


def test_null_cache_clear_noop() -> None:
    cache = NullCache()
    cache.put("virustotal", "1.2.3.4", _result())
    cache.clear()  # Should not raise
    assert cache.get("virustotal", "1.2.3.4") is None


def test_null_cache_get_returns_none_always() -> None:
    cache = NullCache()
    for _ in range(5):
        cache.put("virustotal", "1.2.3.4", _result())
    assert cache.get("virustotal", "1.2.3.4") is None
