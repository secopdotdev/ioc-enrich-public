"""ThreatFox (abuse.ch) enricher.

Endpoint: POST https://threatfox-api.abuse.ch/api/v1/
Auth: auth_key in POST body
Supported types: all
Commercial-ok: True (fair use)
"""

from __future__ import annotations

import asyncio

import httpx

from ioc_enrich.aggregator import map_threatfox_verdict
from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import SourceResult, Verdict
from ioc_enrich.rate_limiter import get_limiter

_TF_URL = "https://threatfox-api.abuse.ch/api/v1/"
_RETRY_WAIT = 10


class ThreatFoxEnricher:
    """ThreatFox abuse.ch enricher."""

    def __init__(self, auth_key: str | None, http_client: httpx.AsyncClient) -> None:
        self._auth_key = auth_key
        self._client = http_client
        self._limiter = get_limiter("threatfox")

    @property
    def name(self) -> str:
        return "threatfox"

    @property
    def supported_types(self) -> frozenset[IocType]:
        return frozenset(
            {IocType.IPV4, IocType.IPV6, IocType.DOMAIN, IocType.URL,
             IocType.MD5, IocType.SHA1, IocType.SHA256}
        )

    @property
    def commercial_ok(self) -> bool:
        return True

    async def enrich(self, ioc: str, ioc_type: IocType) -> SourceResult:  # noqa: ARG002
        """Enrich an IOC against ThreatFox."""
        if not self._auth_key:
            return SourceResult(
                source=self.name, verdict=Verdict.ERROR, detail="no_api_key", cached=False
            )

        payload = {"query": "search_ioc", "search_term": ioc, "auth_key": self._auth_key}

        try:
            async with self._limiter:
                resp = await self._client.post(_TF_URL, json=payload)

            if resp.status_code == 429:
                await asyncio.sleep(_RETRY_WAIT)
                async with self._limiter:
                    resp = await self._client.post(_TF_URL, json=payload)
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
            try:
                query_status: str = data["query_status"]
            except (KeyError, TypeError):
                return SourceResult(
                    source=self.name, verdict=Verdict.ERROR,
                    detail="schema_mismatch:query_status", cached=False,
                )

            if query_status == "no_results":
                return SourceResult(
                    source=self.name, verdict=Verdict.UNKNOWN, detail=None, cached=False
                )

            try:
                results = data["data"]
                confidence: int = results[0]["confidence_level"]
            except (KeyError, TypeError, IndexError):
                return SourceResult(
                    source=self.name, verdict=Verdict.ERROR,
                    detail="schema_mismatch:confidence_level", cached=False,
                )

            return SourceResult(
                source=self.name,
                verdict=map_threatfox_verdict(confidence=confidence, found=True),
                score=float(confidence),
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
