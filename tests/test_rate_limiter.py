"""Tests for rate_limiter.py."""

from __future__ import annotations

import pytest
from aiolimiter import AsyncLimiter

from ioc_enrich.rate_limiter import get_limiter, reset_registry


def test_get_limiter_returns_async_limiter() -> None:
    limiter = get_limiter("virustotal")
    assert isinstance(limiter, AsyncLimiter)


def test_get_limiter_same_instance_returned() -> None:
    """Registry should return the same instance for the same source name."""
    limiter1 = get_limiter("virustotal")
    limiter2 = get_limiter("virustotal")
    assert limiter1 is limiter2


def test_get_limiter_all_configured_sources() -> None:
    sources = [
        "virustotal",
        "abuseipdb",
        "threatfox",
        "malwarebazaar",
        "urlhaus",
        "shodan_internetdb",
        "otx",
        "greynoise",
        "spamhaus",
    ]
    for source in sources:
        limiter = get_limiter(source)
        assert isinstance(limiter, AsyncLimiter), f"Missing limiter for {source}"


def test_get_limiter_unknown_source_raises_keyerror() -> None:
    with pytest.raises(KeyError, match="rate-limiter config"):
        get_limiter("nonexistent_source_xyz")


def test_reset_registry_clears_instances() -> None:
    limiter_before = get_limiter("virustotal")
    reset_registry()
    limiter_after = get_limiter("virustotal")
    # After reset, a new instance is created
    assert limiter_before is not limiter_after
