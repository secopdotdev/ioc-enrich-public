"""In-memory TTL cache for enrichment results.

Cache key: (source_name, normalized_ioc_string)
TTL per source: see _TTL_CONFIGS below.

Thread-safety: cachetools.TTLCache is not thread-safe by default. Under
asyncio (single-threaded event loop), the GIL provides sufficient protection
for simple get/set operations on a shared TTLCache — no explicit lock needed.
This assumption BREAKS under multi-threading; do not use this cache from
multiple OS threads without adding a threading.Lock wrapper.

The --no-cache flag is implemented by passing a NullCache instance
(same interface, always misses, never stores).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import cast

from cachetools import TTLCache

from ioc_enrich.models import SourceResult

# ---------------------------------------------------------------------------
# TTL configuration per source (seconds)
# ---------------------------------------------------------------------------
_TTL_CONFIGS: dict[str, int] = {
    "virustotal": 86400,      # 24 hours
    "otx": 86400,             # 24 hours
    "shodan_internetdb": 86400,  # 24 hours
    "abuseipdb": 3600,        # 1 hour
    "threatfox": 3600,        # 1 hour
    "malwarebazaar": 3600,    # 1 hour
    "urlhaus": 3600,          # 1 hour
    "greynoise": 3600,        # 1 hour
    "spamhaus": 3600,         # 1 hour
}

# Maximum number of entries per source-level cache
_MAX_SIZE = 10_000


class BaseCache(ABC):
    """Abstract cache interface."""

    @abstractmethod
    def get(self, source: str, ioc: str) -> SourceResult | None: ...

    @abstractmethod
    def put(self, source: str, ioc: str, result: SourceResult) -> None: ...

    @abstractmethod
    def clear(self) -> None: ...


class TtlCache(BaseCache):
    """Per-source TTLCache backed by cachetools.

    A separate TTLCache is maintained per source so that different TTL
    values apply to each source without having to encode TTL into the key.
    """

    def __init__(self) -> None:
        self._caches: dict[str, TTLCache[tuple[str, str], SourceResult]] = {}

    def _get_cache(self, source: str) -> TTLCache[tuple[str, str], SourceResult]:
        if source not in self._caches:
            ttl = _TTL_CONFIGS.get(source, 3600)  # default 1 hour for unknown sources
            self._caches[source] = cast(
                "TTLCache[tuple[str, str], SourceResult]",
                TTLCache(maxsize=_MAX_SIZE, ttl=ttl),
            )
        return self._caches[source]

    def get(self, source: str, ioc: str) -> SourceResult | None:
        return self._get_cache(source).get((source, ioc))

    def put(self, source: str, ioc: str, result: SourceResult) -> None:
        self._get_cache(source)[(source, ioc)] = result

    def clear(self) -> None:
        self._caches.clear()


class NullCache(BaseCache):
    """No-op cache — always misses, never stores.

    Used when --no-cache flag is passed to disable caching for the run.
    """

    def get(self, source: str, ioc: str) -> SourceResult | None:  # noqa: ARG002
        return None

    def put(self, source: str, ioc: str, result: SourceResult) -> None:  # noqa: ARG002
        return

    def clear(self) -> None:
        return
