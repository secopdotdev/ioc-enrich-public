"""Per-source rate limiter registry.

Each source gets its own AsyncLimiter instance constructed from the
limits below (chosen around each free tier; check the current terms).

Thread-safety note: aiolimiter is designed for asyncio (single-threaded
event loop). Do not share limiter instances across threads.
"""

from __future__ import annotations

from aiolimiter import AsyncLimiter

# ---------------------------------------------------------------------------
# Rate-limit configuration per source
# ---------------------------------------------------------------------------
# Format: (max_rate, time_period_seconds)
_LIMITER_CONFIGS: dict[str, tuple[float, float]] = {
    "virustotal": (4, 60),          # 4 requests per minute
    "abuseipdb": (1000, 86400),     # 1 000 per day (soft)
    "threatfox": (10, 60),          # conservative fair-use
    "malwarebazaar": (10, 60),      # conservative fair-use
    "urlhaus": (10, 60),            # conservative fair-use
    "shodan_internetdb": (1, 2),    # polite; no published limit
    "otx": (100, 60),               # well within 10 000/hr
    "greynoise": (50, 604800),      # 50 per week
    "spamhaus": (10, 60),           # conservative; DNS-based
}

_registry: dict[str, AsyncLimiter] = {}


def get_limiter(source_name: str) -> AsyncLimiter:
    """Return the AsyncLimiter for the given source.

    Raises KeyError for unknown source names (fail fast rather than silently
    allowing unlimited requests against an unknown source).
    """
    if source_name not in _registry:
        if source_name not in _LIMITER_CONFIGS:
            raise KeyError(f"No rate-limiter config for source: {source_name!r}")
        max_rate, time_period = _LIMITER_CONFIGS[source_name]
        _registry[source_name] = AsyncLimiter(max_rate, time_period)
    return _registry[source_name]


def reset_registry() -> None:
    """Reset all limiter instances (for testing)."""
    _registry.clear()
