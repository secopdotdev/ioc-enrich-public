"""Tests for AbuseIPDB enricher — all HTTP mocked with respx."""

from __future__ import annotations

import httpx
import pytest
import respx

from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import Verdict
from ioc_enrich.sources.abuseipdb import AbuseIPDBEnricher

ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2/check"
FAKE_KEY = "test-key-abuseipdb-xxxx"


@pytest.fixture
def enricher() -> AbuseIPDBEnricher:
    return AbuseIPDBEnricher(api_key=FAKE_KEY, http_client=httpx.AsyncClient())


@pytest.fixture
def enricher_no_key() -> AbuseIPDBEnricher:
    return AbuseIPDBEnricher(api_key=None, http_client=httpx.AsyncClient())


def _resp(score: int) -> httpx.Response:
    return httpx.Response(200, json={"data": {"abuseConfidenceScore": score}})


# ---------------------------------------------------------------------------
# Missing key
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_abuseipdb_no_key(enricher_no_key: AbuseIPDBEnricher) -> None:
    result = await enricher_no_key.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "no_api_key" in result.detail


# ---------------------------------------------------------------------------
# Success paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_abuseipdb_malicious_score_80(enricher: AbuseIPDBEnricher) -> None:
    respx.get(ABUSEIPDB_BASE).mock(return_value=_resp(80))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.MALICIOUS
    assert result.source == "abuseipdb"


@pytest.mark.asyncio
@respx.mock
async def test_abuseipdb_suspicious_score_50(enricher: AbuseIPDBEnricher) -> None:
    respx.get(ABUSEIPDB_BASE).mock(return_value=_resp(50))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.SUSPICIOUS


@pytest.mark.asyncio
@respx.mock
async def test_abuseipdb_clean_score_5(enricher: AbuseIPDBEnricher) -> None:
    respx.get(ABUSEIPDB_BASE).mock(return_value=_resp(5))
    result = await enricher.enrich("8.8.8.8", IocType.IPV4)
    assert result.verdict == Verdict.CLEAN


# ---------------------------------------------------------------------------
# Error paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_abuseipdb_429(enricher: AbuseIPDBEnricher) -> None:
    respx.get(ABUSEIPDB_BASE).mock(return_value=httpx.Response(429))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "rate_limited" in result.detail


@pytest.mark.asyncio
@respx.mock
async def test_abuseipdb_500(enricher: AbuseIPDBEnricher) -> None:
    respx.get(ABUSEIPDB_BASE).mock(return_value=httpx.Response(500))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "server_error" in result.detail


@pytest.mark.asyncio
@respx.mock
async def test_abuseipdb_connection_error(enricher: AbuseIPDBEnricher) -> None:
    respx.get(ABUSEIPDB_BASE).mock(side_effect=httpx.ConnectError("unreachable"))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR


@pytest.mark.asyncio
@respx.mock
async def test_abuseipdb_schema_mismatch(enricher: AbuseIPDBEnricher) -> None:
    respx.get(ABUSEIPDB_BASE).mock(return_value=httpx.Response(200, json={"data": {}}))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "schema_mismatch" in result.detail


# ---------------------------------------------------------------------------
# Source metadata
# ---------------------------------------------------------------------------


def test_abuseipdb_name(enricher: AbuseIPDBEnricher) -> None:
    assert enricher.name == "abuseipdb"


def test_abuseipdb_commercial_ok(enricher: AbuseIPDBEnricher) -> None:
    assert enricher.commercial_ok is True


def test_abuseipdb_supported_types(enricher: AbuseIPDBEnricher) -> None:
    assert IocType.IPV4 in enricher.supported_types
    assert IocType.IPV6 in enricher.supported_types
    assert IocType.DOMAIN not in enricher.supported_types
