"""Tests for AlienVault OTX enricher — all HTTP mocked with respx."""

from __future__ import annotations

import httpx
import pytest
import respx

from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import Verdict
from ioc_enrich.sources.otx import OTXEnricher

OTX_BASE = "https://otx.alienvault.com/api/v1/indicators"
FAKE_KEY = "test-key-otx-xxxx"


@pytest.fixture
def enricher() -> OTXEnricher:
    return OTXEnricher(api_key=FAKE_KEY, http_client=httpx.AsyncClient())


@pytest.fixture
def enricher_no_key() -> OTXEnricher:
    return OTXEnricher(api_key=None, http_client=httpx.AsyncClient())


def _resp(pulse_count: int) -> httpx.Response:
    return httpx.Response(
        200,
        json={"pulse_info": {"count": pulse_count, "pulses": []}},
    )


# ---------------------------------------------------------------------------
# Missing key
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_otx_no_key(enricher_no_key: OTXEnricher) -> None:
    result = await enricher_no_key.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "no_api_key" in result.detail


# ---------------------------------------------------------------------------
# Success paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_otx_malicious_5_pulses(enricher: OTXEnricher) -> None:
    respx.get(f"{OTX_BASE}/IPv4/1.2.3.4/general").mock(return_value=_resp(5))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.MALICIOUS
    assert result.source == "otx"


@pytest.mark.asyncio
@respx.mock
async def test_otx_suspicious_1_pulse(enricher: OTXEnricher) -> None:
    respx.get(f"{OTX_BASE}/IPv4/1.2.3.4/general").mock(return_value=_resp(1))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.SUSPICIOUS


@pytest.mark.asyncio
@respx.mock
async def test_otx_zero_pulses_is_unknown(enricher: OTXEnricher) -> None:
    """OTX count=0 is UNKNOWN, NOT CLEAN — absence ≠ verified benign."""
    respx.get(f"{OTX_BASE}/IPv4/8.8.8.8/general").mock(return_value=_resp(0))
    result = await enricher.enrich("8.8.8.8", IocType.IPV4)
    assert result.verdict == Verdict.UNKNOWN


@pytest.mark.asyncio
@respx.mock
async def test_otx_domain(enricher: OTXEnricher) -> None:
    respx.get(f"{OTX_BASE}/domain/evil.com/general").mock(return_value=_resp(3))
    result = await enricher.enrich("evil.com", IocType.DOMAIN)
    assert result.verdict == Verdict.MALICIOUS


@pytest.mark.asyncio
@respx.mock
async def test_otx_hash_md5(enricher: OTXEnricher) -> None:
    md5 = "44d88612fea8a8f36de82e1278abb02f"
    respx.get(f"{OTX_BASE}/file/{md5}/general").mock(return_value=_resp(5))
    result = await enricher.enrich(md5, IocType.MD5)
    assert result.verdict == Verdict.MALICIOUS


# ---------------------------------------------------------------------------
# Error paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_otx_429(enricher: OTXEnricher) -> None:
    respx.get(f"{OTX_BASE}/IPv4/1.2.3.4/general").mock(return_value=httpx.Response(429))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "rate_limited" in result.detail


@pytest.mark.asyncio
@respx.mock
async def test_otx_connection_error(enricher: OTXEnricher) -> None:
    respx.get(f"{OTX_BASE}/IPv4/1.2.3.4/general").mock(
        side_effect=httpx.ConnectError("unreachable")
    )
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR


@pytest.mark.asyncio
@respx.mock
async def test_otx_schema_mismatch(enricher: OTXEnricher) -> None:
    respx.get(f"{OTX_BASE}/IPv4/1.2.3.4/general").mock(
        return_value=httpx.Response(200, json={})
    )
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "schema_mismatch" in result.detail


# ---------------------------------------------------------------------------
# Source metadata
# ---------------------------------------------------------------------------


def test_otx_name(enricher: OTXEnricher) -> None:
    assert enricher.name == "otx"


def test_otx_commercial_ok(enricher: OTXEnricher) -> None:
    assert enricher.commercial_ok is True


def test_otx_supported_types(enricher: OTXEnricher) -> None:
    assert IocType.IPV4 in enricher.supported_types
    assert IocType.DOMAIN in enricher.supported_types
    assert IocType.URL in enricher.supported_types
    assert IocType.MD5 in enricher.supported_types
