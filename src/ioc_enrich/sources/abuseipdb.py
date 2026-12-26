"""AbuseIPDB v2 enricher.

Endpoint: GET https://api.abuseipdb.com/api/v2/check
Auth: Key header
Supported types: IPv4, IPv6
Commercial-ok: True (verify at scale)
"""

from __future__ import annotations

import asyncio

import httpx

from ioc_enrich.aggregator import map_abuseipdb_verdict
from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import SourceResult, Verdict
from ioc_enrich.rate_limiter import get_limiter

_ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
_RETRY_WAIT = 10


class AbuseIPDBEnricher:
    """AbuseIPDB v2 enricher."""

    def __init__(self, api_key: str | None, http_client: httpx.AsyncClient) -> None:
        self._api_key = api_key
        self._client = http_client
        self._limiter = get_limiter("abuseipdb")

    @property
    def name(self) -> str:
        return "abuseipdb"

    @property
    def supported_types(self) -> frozenset[IocType]:
        return frozenset({IocType.IPV4, IocType.IPV6})

    @property
    def commercial_ok(self) -> bool:
        return True

    async def enrich(self, ioc: str, ioc_type: IocType) -> SourceResult:  # noqa: ARG002
        """Enrich an IP address against AbuseIPDB v2."""
        if not self._api_key:
            return SourceResult(
                source=self.name, verdict=Verdict.ERROR, detail="no_api_key", cached=False
            )

        headers = {"Key": self._api_key, "Accept": "application/json"}
        params = {"ipAddress": ioc, "maxAgeInDays": "90", "verbose": ""}

        try:
            async with self._limiter:
                resp = await self._client.get(_ABUSEIPDB_URL, headers=headers, params=params)

            if resp.status_code == 429:
                await asyncio.sleep(_RETRY_WAIT)
                async with self._limiter:
                    resp = await self._client.get(
                        _ABUSEIPDB_URL, headers=headers, params=params
                    )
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

            if resp.status_code not in (200,):
                return SourceResult(
                    source=self.name, verdict=Verdict.ERROR,
                    detail=f"http_error:{resp.status_code}", cached=False,
                )

            data = resp.json()
            try:
                score: int = data["data"]["abuseConfidenceScore"]
            except (KeyError, TypeError):
                return SourceResult(
                    source=self.name, verdict=Verdict.ERROR,
                    detail="schema_mismatch:abuseConfidenceScore", cached=False,
                )

            return SourceResult(
                source=self.name,
                verdict=map_abuseipdb_verdict(score),
                score=float(score),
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
