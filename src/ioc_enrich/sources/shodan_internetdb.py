"""Shodan InternetDB enricher.

Endpoint: GET https://internetdb.shodan.io/{ip}
Auth: None (no key required)
Supported types: IPv4 only
Commercial-ok: False (non-commercial only)

Note: No published rate limit. Use AsyncLimiter(1, 2) — 1 request per 2 seconds —
as a polite default.
"""

from __future__ import annotations

import asyncio

import httpx

from ioc_enrich.aggregator import map_shodan_verdict
from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import SourceResult, Verdict
from ioc_enrich.rate_limiter import get_limiter

_SHODAN_BASE = "https://internetdb.shodan.io"
_RETRY_WAIT = 10


class ShodanInternetDBEnricher:
    """Shodan InternetDB enricher — no API key required."""

    def __init__(self, http_client: httpx.AsyncClient) -> None:
        self._client = http_client
        self._limiter = get_limiter("shodan_internetdb")

    @property
    def name(self) -> str:
        return "shodan_internetdb"

    @property
    def supported_types(self) -> frozenset[IocType]:
        return frozenset({IocType.IPV4})

    @property
    def commercial_ok(self) -> bool:
        return False  # Non-commercial only

    async def enrich(self, ioc: str, ioc_type: IocType) -> SourceResult:  # noqa: ARG002
        """Enrich an IPv4 address against Shodan InternetDB."""
        url = f"{_SHODAN_BASE}/{ioc}"

        try:
            async with self._limiter:
                resp = await self._client.get(url)

            if resp.status_code == 404:
                return SourceResult(
                    source=self.name, verdict=Verdict.UNKNOWN,
                    detail="not_in_shodan", cached=False,
                )

            if resp.status_code == 429:
                await asyncio.sleep(_RETRY_WAIT)
                async with self._limiter:
                    resp = await self._client.get(url)
                if resp.status_code == 429:
                    return SourceResult(
                        source=self.name, verdict=Verdict.ERROR,
                        detail="rate_limited", cached=False,
                    )

            if resp.status_code >= 500:
                return SourceResult(
                    source=self.name, verdict=Verdict.ERROR,
                    detail=f"server_error:{resp.status_code}", cached=False,
                )

            if resp.status_code != 200:
                return SourceResult(
                    source=self.name, verdict=Verdict.ERROR,
                    detail=f"http_error:{resp.status_code}", cached=False,
                )

            data = resp.json()
            vulns: list[str] = data.get("vulns", [])
            ports: list[int] = data.get("ports", [])
            hostnames: list[str] = data.get("hostnames", [])
            detail = f"ports={ports},hostnames={hostnames}" if ports or hostnames else None

            return SourceResult(
                source=self.name,
                verdict=map_shodan_verdict(vulns),
                score=float(len(vulns)),
                detail=detail,
                cached=False,
            )

        except httpx.TimeoutException:
            return SourceResult(
                source=self.name, verdict=Verdict.ERROR, detail="timeout", cached=False
            )
        except httpx.ConnectError:
            return SourceResult(
                source=self.name, verdict=Verdict.ERROR, detail="connection_error", cached=False
            )
        except Exception as exc:  # noqa: BLE001
            return SourceResult(
                source=self.name,
                verdict=Verdict.ERROR,
                detail=f"unexpected:{type(exc).__name__}",
                cached=False,
            )
