"""Tests for ThreatFox enricher — all HTTP mocked with respx."""

from __future__ import annotations

import httpx
import pytest
import respx

from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import Verdict
from ioc_enrich.sources.threatfox import ThreatFoxEnricher

TF_URL = "https://threatfox-api.abuse.ch/api/v1/"
FAKE_KEY = "test-key-abusech-xxxx"


@pytest.fixture
def enricher() -> ThreatFoxEnricher:
    return ThreatFoxEnricher(auth_key=FAKE_KEY, http_client=httpx.AsyncClient())


@pytest.fixture
def enricher_no_key() -> ThreatFoxEnricher:
    return ThreatFoxEnricher(auth_key=None, http_client=httpx.AsyncClient())


def _found_resp(confidence: int) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "query_status": "ok",
            "data": [{"confidence_level": confidence, "ioc_type": "ip:port", "malware": "Cobalt"}],
        },
    )


def _not_found_resp() -> httpx.Response:
    return httpx.Response(200, json={"query_status": "no_results", "data": []})


# ---------------------------------------------------------------------------
# Missing key
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_threatfox_no_key(enricher_no_key: ThreatFoxEnricher) -> None:
    result = await enricher_no_key.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "no_api_key" in result.detail


# ---------------------------------------------------------------------------
# Success paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_threatfox_malicious_high_confidence(enricher: ThreatFoxEnricher) -> None:
    respx.post(TF_URL).mock(return_value=_found_resp(90))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.MALICIOUS
    assert result.source == "threatfox"


@pytest.mark.asyncio
@respx.mock
async def test_threatfox_suspicious_medium_confidence(enricher: ThreatFoxEnricher) -> None:
    respx.post(TF_URL).mock(return_value=_found_resp(50))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.SUSPICIOUS


@pytest.mark.asyncio
@respx.mock
async def test_threatfox_not_found_is_unknown(enricher: ThreatFoxEnricher) -> None:
    respx.post(TF_URL).mock(return_value=_not_found_resp())
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.UNKNOWN


# ---------------------------------------------------------------------------
# Error paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_threatfox_429(enricher: ThreatFoxEnricher) -> None:
    respx.post(TF_URL).mock(return_value=httpx.Response(429))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "rate_limited" in result.detail


@pytest.mark.asyncio
@respx.mock
async def test_threatfox_connection_error(enricher: ThreatFoxEnricher) -> None:
    respx.post(TF_URL).mock(side_effect=httpx.ConnectError("unreachable"))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR


@pytest.mark.asyncio
@respx.mock
async def test_threatfox_schema_mismatch(enricher: ThreatFoxEnricher) -> None:
    respx.post(TF_URL).mock(return_value=httpx.Response(200, json={}))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "schema_mismatch" in result.detail


# ---------------------------------------------------------------------------
# Source metadata
# ---------------------------------------------------------------------------


def test_threatfox_name(enricher: ThreatFoxEnricher) -> None:
    assert enricher.name == "threatfox"


def test_threatfox_commercial_ok(enricher: ThreatFoxEnricher) -> None:
    assert enricher.commercial_ok is True


def test_threatfox_supported_types(enricher: ThreatFoxEnricher) -> None:
    assert IocType.IPV4 in enricher.supported_types
    assert IocType.DOMAIN in enricher.supported_types
    assert IocType.MD5 in enricher.supported_types
