"""Tests for Shodan InternetDB enricher — all HTTP mocked with respx."""

from __future__ import annotations

import httpx
import pytest
import respx

from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import Verdict
from ioc_enrich.sources.shodan_internetdb import ShodanInternetDBEnricher

SHODAN_BASE = "https://internetdb.shodan.io"


@pytest.fixture
def enricher() -> ShodanInternetDBEnricher:
    return ShodanInternetDBEnricher(http_client=httpx.AsyncClient())


# ---------------------------------------------------------------------------
# Success paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_shodan_vulns_suspicious(enricher: ShodanInternetDBEnricher) -> None:
    respx.get(f"{SHODAN_BASE}/1.2.3.4").mock(
        return_value=httpx.Response(
            200,
            json={
                "ip": "1.2.3.4",
                "ports": [22, 443],
                "vulns": ["CVE-2021-44228", "CVE-2022-0001"],
                "hostnames": ["evil.example.com"],
                "tags": [],
            },
        )
    )
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.SUSPICIOUS
    assert result.source == "shodan_internetdb"


@pytest.mark.asyncio
@respx.mock
async def test_shodan_no_vulns_clean(enricher: ShodanInternetDBEnricher) -> None:
    respx.get(f"{SHODAN_BASE}/8.8.8.8").mock(
        return_value=httpx.Response(
            200,
            json={"ip": "8.8.8.8", "ports": [443], "vulns": [], "hostnames": [], "tags": []},
        )
    )
    result = await enricher.enrich("8.8.8.8", IocType.IPV4)
    assert result.verdict == Verdict.CLEAN


@pytest.mark.asyncio
@respx.mock
async def test_shodan_404_not_in_db(enricher: ShodanInternetDBEnricher) -> None:
    respx.get(f"{SHODAN_BASE}/10.0.0.1").mock(return_value=httpx.Response(404))
    result = await enricher.enrich("10.0.0.1", IocType.IPV4)
    assert result.verdict == Verdict.UNKNOWN


# ---------------------------------------------------------------------------
# Error paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_shodan_429(enricher: ShodanInternetDBEnricher) -> None:
    respx.get(f"{SHODAN_BASE}/1.2.3.4").mock(return_value=httpx.Response(429))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR
    assert result.detail is not None
    assert "rate_limited" in result.detail


@pytest.mark.asyncio
@respx.mock
async def test_shodan_connection_error(enricher: ShodanInternetDBEnricher) -> None:
    respx.get(f"{SHODAN_BASE}/1.2.3.4").mock(side_effect=httpx.ConnectError("unreachable"))
    result = await enricher.enrich("1.2.3.4", IocType.IPV4)
    assert result.verdict == Verdict.ERROR


# ---------------------------------------------------------------------------
# Source metadata
# ---------------------------------------------------------------------------


def test_shodan_name(enricher: ShodanInternetDBEnricher) -> None:
    assert enricher.name == "shodan_internetdb"


def test_shodan_not_commercial_ok(enricher: ShodanInternetDBEnricher) -> None:
    assert enricher.commercial_ok is False


def test_shodan_supported_types(enricher: ShodanInternetDBEnricher) -> None:
    assert IocType.IPV4 in enricher.supported_types
    assert IocType.DOMAIN not in enricher.supported_types
