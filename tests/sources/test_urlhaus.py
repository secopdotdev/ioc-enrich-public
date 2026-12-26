"""Tests for URLhaus enricher — all HTTP mocked with respx."""

from __future__ import annotations

import httpx
import pytest
import respx

from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import Verdict
from ioc_enrich.sources.urlhaus import URLhausEnricher

URL_EP = "https://urlhaus-api.abuse.ch/v1/url/"
HOST_EP = "https://urlhaus-api.abuse.ch/v1/host/"
HASH_EP = "https://urlhaus-api.abuse.ch/v1/payload/"
FAKE_KEY = "test-key-abusech-xxxx"


@pytest.fixture
def enricher() -> URLhausEnricher:
    return URLhausEnricher(auth_key=FAKE_KEY, http_client=httpx.AsyncClient())


@pytest.fixture
def enricher_no_key() -> URLhausEnricher:
    return URLhausEnricher(auth_key=None, http_client=httpx.AsyncClient())


# ---------------------------------------------------------------------------
# Missing key
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_urlhaus_no_key(enricher_no_key: URLhausEnricher) -> None:
    result = await enricher_no_key.enrich("https://evil.com/malware", IocType.URL)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "no_api_key" in result.detail


# ---------------------------------------------------------------------------
# URL endpoint
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_urlhaus_url_online_malicious(enricher: URLhausEnricher) -> None:
    respx.post(URL_EP).mock(
        return_value=httpx.Response(
            200,
            json={"query_status": "is_host", "url_status": "online", "threat": "malware_download"},
        )
    )
    result = await enricher.enrich("https://evil.com/malware", IocType.URL)
    assert result.verdict == Verdict.MALICIOUS
    assert result.source == "urlhaus"


@pytest.mark.asyncio
@respx.mock
async def test_urlhaus_url_offline_suspicious(enricher: URLhausEnricher) -> None:
    respx.post(URL_EP).mock(
        return_value=httpx.Response(
            200, json={"query_status": "is_host", "url_status": "offline", "threat": None}
        )
    )
    result = await enricher.enrich("https://evil.com/old", IocType.URL)
    assert result.verdict == Verdict.SUSPICIOUS


@pytest.mark.asyncio
@respx.mock
async def test_urlhaus_url_not_found(enricher: URLhausEnricher) -> None:
    respx.post(URL_EP).mock(
        return_value=httpx.Response(200, json={"query_status": "no_results"})
    )
    result = await enricher.enrich("https://benign.com/page", IocType.URL)
    assert result.verdict == Verdict.UNKNOWN


# ---------------------------------------------------------------------------
# Domain endpoint
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_urlhaus_domain(enricher: URLhausEnricher) -> None:
    respx.post(HOST_EP).mock(
        return_value=httpx.Response(
            200,
            json={"query_status": "is_host", "url_status": "online", "threat": "malware_download"},
        )
    )
    result = await enricher.enrich("evil.com", IocType.DOMAIN)
    assert result.verdict == Verdict.MALICIOUS


# ---------------------------------------------------------------------------
# Hash endpoint
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_urlhaus_hash_found(enricher: URLhausEnricher) -> None:
    respx.post(HASH_EP).mock(
        return_value=httpx.Response(
            200,
            json={
                "query_status": "ok",
                "md5_hash": "44d88612fea8a8f36de82e1278abb02f",
                "url_status": "online",
                "threat": "malware_download",
            },
        )
    )
    result = await enricher.enrich("44d88612fea8a8f36de82e1278abb02f", IocType.MD5)
    assert result.verdict == Verdict.MALICIOUS


# ---------------------------------------------------------------------------
# Error paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_urlhaus_429(enricher: URLhausEnricher) -> None:
    respx.post(URL_EP).mock(return_value=httpx.Response(429))
    result = await enricher.enrich("https://evil.com/malware", IocType.URL)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "rate_limited" in result.detail


@pytest.mark.asyncio
@respx.mock
async def test_urlhaus_connection_error(enricher: URLhausEnricher) -> None:
    respx.post(URL_EP).mock(side_effect=httpx.ConnectError("unreachable"))
    result = await enricher.enrich("https://evil.com/malware", IocType.URL)
    assert result.verdict == Verdict.ERROR


# ---------------------------------------------------------------------------
# Source metadata
# ---------------------------------------------------------------------------


def test_urlhaus_name(enricher: URLhausEnricher) -> None:
    assert enricher.name == "urlhaus"


def test_urlhaus_commercial_ok(enricher: URLhausEnricher) -> None:
    assert enricher.commercial_ok is True


def test_urlhaus_supported_types(enricher: URLhausEnricher) -> None:
    assert IocType.URL in enricher.supported_types
    assert IocType.DOMAIN in enricher.supported_types
    assert IocType.MD5 in enricher.supported_types
    assert IocType.SHA256 in enricher.supported_types
