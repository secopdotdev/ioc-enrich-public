"""Tests for VirusTotal enricher — all HTTP mocked with respx (hermetic)."""

from __future__ import annotations

import httpx
import pytest
import respx

from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import Verdict
from ioc_enrich.sources.virustotal import VirusTotalEnricher

VT_BASE = "https://www.virustotal.com/api/v3"
FAKE_KEY = "test-key-vt-xxxx"

_MALICIOUS_STATS = {"malicious": 5, "suspicious": 0, "undetected": 20, "harmless": 55}
_CLEAN_STATS = {"malicious": 0, "suspicious": 0, "undetected": 5, "harmless": 60}


@pytest.fixture
def enricher() -> VirusTotalEnricher:
    return VirusTotalEnricher(api_key=FAKE_KEY, http_client=httpx.AsyncClient())


@pytest.fixture
def enricher_no_key() -> VirusTotalEnricher:
    return VirusTotalEnricher(api_key=None, http_client=httpx.AsyncClient())


# ---------------------------------------------------------------------------
# Missing key — immediately returns ERROR, no HTTP call made
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_vt_no_key_returns_error(enricher_no_key: VirusTotalEnricher) -> None:
    result = await enricher_no_key.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "no_api_key" in result.detail


# ---------------------------------------------------------------------------
# Success paths — IP, domain, hash
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_vt_ip_malicious(enricher: VirusTotalEnricher) -> None:
    respx.get(f"{VT_BASE}/ip_addresses/1.2.3.4").mock(
        return_value=httpx.Response(
            200,
            json={"data": {"attributes": {"last_analysis_stats": _MALICIOUS_STATS}}},
        )
    )
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.MALICIOUS
    assert result.source == "virustotal"
    assert result.cached is False


@pytest.mark.asyncio
@respx.mock
async def test_vt_ip_clean(enricher: VirusTotalEnricher) -> None:
    respx.get(f"{VT_BASE}/ip_addresses/8.8.8.8").mock(
        return_value=httpx.Response(
            200,
            json={"data": {"attributes": {"last_analysis_stats": _CLEAN_STATS}}},
        )
    )
    result = await enricher.enrich("8.8.8.8", IocType.IPV4)
    assert result.verdict == Verdict.CLEAN


@pytest.mark.asyncio
@respx.mock
async def test_vt_domain(enricher: VirusTotalEnricher) -> None:
    respx.get(f"{VT_BASE}/domains/evil.com").mock(
        return_value=httpx.Response(
            200,
            json={"data": {"attributes": {"last_analysis_stats": _MALICIOUS_STATS}}},
        )
    )
    result = await enricher.enrich("evil.com", IocType.DOMAIN)
    assert result.verdict == Verdict.MALICIOUS


@pytest.mark.asyncio
@respx.mock
async def test_vt_hash_md5(enricher: VirusTotalEnricher) -> None:
    md5 = "44d88612fea8a8f36de82e1278abb02f"
    respx.get(f"{VT_BASE}/files/{md5}").mock(
        return_value=httpx.Response(
            200,
            json={"data": {"attributes": {"last_analysis_stats": _MALICIOUS_STATS}}},
        )
    )
    result = await enricher.enrich(md5, IocType.MD5)
    assert result.verdict == Verdict.MALICIOUS


# ---------------------------------------------------------------------------
# URL enrichment — IOC arrives pre-stripped (stripping is in ioc_detector)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_vt_url_query_stripped(enricher: VirusTotalEnricher) -> None:
    """VT enricher receives a pre-stripped URL (normalize happens in classify()).

    The data-exfil strip is applied in ioc_detector.classify() so
    all IOCs arriving at enrich() are already canonical.  This test verifies
    that a pre-stripped URL produces the correct base64url endpoint and a
    MALICIOUS verdict.
    """
    import base64

    # Simulate the IOC as it arrives after parse_ioc() — already stripped
    stripped_url = "https://evil.com/payload"
    url_id = base64.urlsafe_b64encode(stripped_url.encode()).rstrip(b"=").decode()

    respx.get(f"{VT_BASE}/urls/{url_id}").mock(
        return_value=httpx.Response(
            200,
            json={"data": {"attributes": {"last_analysis_stats": _MALICIOUS_STATS}}},
        )
    )
    result = await enricher.enrich(stripped_url, IocType.URL)
    assert result.verdict == Verdict.MALICIOUS
    # Confirm the correct endpoint was called exactly once
    assert respx.calls.call_count == 1


# ---------------------------------------------------------------------------
# Error paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_vt_429_returns_error(enricher: VirusTotalEnricher) -> None:
    respx.get(f"{VT_BASE}/ip_addresses/1.2.3.4").mock(
        return_value=httpx.Response(429)
    )
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "rate_limited" in result.detail


@pytest.mark.asyncio
@respx.mock
async def test_vt_500_returns_error(enricher: VirusTotalEnricher) -> None:
    respx.get(f"{VT_BASE}/ip_addresses/1.2.3.4").mock(
        return_value=httpx.Response(500)
    )
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "server_error" in result.detail


@pytest.mark.asyncio
@respx.mock
async def test_vt_connection_error_returns_error(enricher: VirusTotalEnricher) -> None:
    respx.get(f"{VT_BASE}/ip_addresses/1.2.3.4").mock(
        side_effect=httpx.ConnectError("unreachable")
    )
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None


@pytest.mark.asyncio
@respx.mock
async def test_vt_timeout_returns_error(enricher: VirusTotalEnricher) -> None:
    respx.get(f"{VT_BASE}/ip_addresses/1.2.3.4").mock(
        side_effect=httpx.TimeoutException("timed out")
    )
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR


@pytest.mark.asyncio
@respx.mock
async def test_vt_schema_mismatch_returns_error(enricher: VirusTotalEnricher) -> None:
    """Missing 'attributes' field in response → schema_mismatch."""
    respx.get(f"{VT_BASE}/ip_addresses/1.2.3.4").mock(
        return_value=httpx.Response(200, json={"data": {}})
    )
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "schema_mismatch" in result.detail


# ---------------------------------------------------------------------------
# Source metadata
# ---------------------------------------------------------------------------


def test_vt_source_name(enricher: VirusTotalEnricher) -> None:
    assert enricher.name == "virustotal"


def test_vt_not_commercial_ok(enricher: VirusTotalEnricher) -> None:
    assert enricher.commercial_ok is False


def test_vt_supported_types(enricher: VirusTotalEnricher) -> None:
    assert IocType.IPV4 in enricher.supported_types
    assert IocType.DOMAIN in enricher.supported_types
    assert IocType.URL in enricher.supported_types
    assert IocType.MD5 in enricher.supported_types
    assert IocType.SHA256 in enricher.supported_types
