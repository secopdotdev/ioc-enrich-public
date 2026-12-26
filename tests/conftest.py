"""Shared test fixtures and configuration."""

from __future__ import annotations

import pytest

from ioc_enrich.rate_limiter import reset_registry


@pytest.fixture(autouse=True)
def reset_rate_limiters() -> None:
    """Reset the rate limiter registry before each test.

    aiolimiter instances are bound to an event loop. pytest-asyncio creates
    a new event loop per test by default; reusing limiter instances across
    tests causes 'being re-used across loops' warnings. Reset ensures each
    test gets fresh limiter instances.
    """
    reset_registry()
