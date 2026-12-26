"""Tests for Settings — env var coercion and edge cases."""

from __future__ import annotations

import pytest

from ioc_enrich.config import Settings, reset_settings


@pytest.fixture(autouse=True)
def _reset() -> None:
    """Reset the Settings singleton before each test."""
    reset_settings()


# ---------------------------------------------------------------------------
# enabled_sources coercion
# ---------------------------------------------------------------------------


def test_enabled_sources_empty_string_becomes_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """IOCENRICH_ENABLED_SOURCES="" must resolve to None (meaning all sources)."""
    monkeypatch.setenv("IOCENRICH_ENABLED_SOURCES", "")
    s = Settings()
    assert s.enabled_sources is None


def test_enabled_sources_csv_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    """IOCENRICH_ENABLED_SOURCES=a,b,c → ['a', 'b', 'c']"""
    monkeypatch.setenv("IOCENRICH_ENABLED_SOURCES", "virustotal,abuseipdb")
    s = Settings()
    assert s.enabled_sources == ["virustotal", "abuseipdb"]


def test_enabled_sources_unset_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unset IOCENRICH_ENABLED_SOURCES → None."""
    monkeypatch.delenv("IOCENRICH_ENABLED_SOURCES", raising=False)
    s = Settings()
    assert s.enabled_sources is None


def test_enabled_sources_csv_with_spaces(monkeypatch: pytest.MonkeyPatch) -> None:
    """CSV values with surrounding spaces are stripped."""
    monkeypatch.setenv("IOCENRICH_ENABLED_SOURCES", " virustotal , abuseipdb ")
    s = Settings()
    assert s.enabled_sources == ["virustotal", "abuseipdb"]


def test_enabled_sources_single_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("IOCENRICH_ENABLED_SOURCES", "shodan_internetdb")
    s = Settings()
    assert s.enabled_sources == ["shodan_internetdb"]


# ---------------------------------------------------------------------------
# API key fields use SecretStr
# ---------------------------------------------------------------------------


def test_vt_api_key_is_secret_str(monkeypatch: pytest.MonkeyPatch) -> None:
    """VT_API_KEY must be wrapped in SecretStr — never plain str."""
    from pydantic import SecretStr

    monkeypatch.setenv("VT_API_KEY", "test-key-value")
    s = Settings()
    assert s.vt_api_key is not None
    assert isinstance(s.vt_api_key, SecretStr)
    # get_secret_value() is the only way to read the raw key
    assert s.vt_api_key.get_secret_value() == "test-key-value"


def test_vt_api_key_unset_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    s = Settings()
    assert s.vt_api_key is None


# ---------------------------------------------------------------------------
# Behaviour defaults
# ---------------------------------------------------------------------------


def test_commercial_safe_default_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("IOCENRICH_COMMERCIAL_SAFE", raising=False)
    s = Settings()
    assert s.commercial_safe is False


def test_cache_enabled_default_true(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("IOCENRICH_CACHE_ENABLED", raising=False)
    s = Settings()
    assert s.cache_enabled is True


def test_output_format_default_table(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("IOCENRICH_FORMAT", raising=False)
    s = Settings()
    assert s.output_format == "table"
