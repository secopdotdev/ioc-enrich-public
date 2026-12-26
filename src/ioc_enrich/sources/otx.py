"""AlienVault OTX enricher.

Endpoint: GET https://otx.alienvault.com/api/v1/indicators/{type}/{ioc}/general
Auth: X-OTX-API-KEY header
Supported types: all
Commercial-ok: True (not confirmed; check the OTX terms before commercial use)
"""

from __future__ import annotations

import asyncio

import httpx

from ioc_enrich.aggregator import map_otx_verdict
from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import SourceResult, Verdict
from ioc_enrich.rate_limiter import get_limiter

_OTX_BASE = "https://otx.alienvault.com/api/v1/indicators"
_RETRY_WAIT = 10

# OTX endpoint type segment per IOC type
_OTX_TYPE_MAP: dict[IocType, str] = {
    IocType.IPV4: "IPv4",
    IocType.IPV6: "IPv6",
    IocType.DOMAIN: "domain",
    IocType.URL: "url",
    IocType.MD5: "file",
    IocType.SHA1: "file",
    IocType.SHA256: "file",
}


class OTXEnricher:
    """AlienVault OTX enricher."""

    def __init__(self, api_key: str | None, http_client: httpx.AsyncClient) -> None:
        self._api_key = api_key
        self._client = http_client
        self._limiter = get_limiter("otx")

    @property
    def name(self) -> str:
        return "otx"

    @property
    def supported_types(self) -> frozenset[IocType]:
        return frozenset(
            {IocType.IPV4, IocType.IPV6, IocType.DOMAIN, IocType.URL,
             IocType.MD5, IocType.SHA1, IocType.SHA256}
        )

    @property
    def commercial_ok(self) -> bool:
        return True

    async def enrich(self, ioc: str, ioc_type: IocType) -> SourceResult:
        """Enrich an IOC against AlienVault OTX."""
        if not self._api_key:
            return SourceResult(
                source=self.name, verdict=Verdict.ERROR, detail="no_api_key", cached=False
            )

        otx_type = _OTX_TYPE_MAP.get(ioc_type)
        if otx_type is None:
            return SourceResult(
                source=self.name, verdict=Verdict.ERROR,
                detail=f"unsupported_type:{ioc_type}", cached=False,
            )

        url = f"{_OTX_BASE}/{otx_type}/{ioc}/general"
        headers = {"X-OTX-API-KEY": self._api_key}

        try:
            async with self._limiter:
                resp = await self._client.get(url, headers=headers)

            if resp.status_code == 429:
                await asyncio.sleep(_RETRY_WAIT)
                async with self._limiter:
                    resp = await self._client.get(url, headers=headers)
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

            if resp.status_code == 404:
                return SourceResult(
                    source=self.name, verdict=Verdict.UNKNOWN,
                    detail="not_found", cached=False,
                )

            if resp.status_code != 200:
                return SourceResult(
                    source=self.name, verdict=Verdict.ERROR,
                    detail=f"http_error:{resp.status_code}", cached=False,
                )

            data = resp.json()
            try:
                pulse_count: int = data["pulse_info"]["count"]
            except (KeyError, TypeError):
                return SourceResult(
                    source=self.name, verdict=Verdict.ERROR,
                    detail="schema_mismatch:pulse_info.count", cached=False,
                )

            return SourceResult(
                source=self.name,
                verdict=map_otx_verdict(pulse_count),
                score=float(pulse_count),
                detail=None,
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
