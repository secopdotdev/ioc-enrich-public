"""URLhaus (abuse.ch) enricher.

Endpoints vary by IOC type:
- URL: POST https://urlhaus-api.abuse.ch/v1/url/
- Domain/host: POST https://urlhaus-api.abuse.ch/v1/host/
- Hash (md5/sha256): POST https://urlhaus-api.abuse.ch/v1/payload/

Auth: auth_key in POST body
Supported types: URL, DOMAIN, MD5, SHA256
Commercial-ok: True (fair use)
"""

from __future__ import annotations

import asyncio

import httpx

from ioc_enrich.aggregator import map_urlhaus_verdict
from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import SourceResult, Verdict
from ioc_enrich.rate_limiter import get_limiter

_URL_EP = "https://urlhaus-api.abuse.ch/v1/url/"
_HOST_EP = "https://urlhaus-api.abuse.ch/v1/host/"
_HASH_EP = "https://urlhaus-api.abuse.ch/v1/payload/"
_RETRY_WAIT = 10


class URLhausEnricher:
    """URLhaus abuse.ch enricher."""

    def __init__(self, auth_key: str | None, http_client: httpx.AsyncClient) -> None:
        self._auth_key = auth_key
        self._client = http_client
        self._limiter = get_limiter("urlhaus")

    @property
    def name(self) -> str:
        return "urlhaus"

    @property
    def supported_types(self) -> frozenset[IocType]:
        return frozenset({IocType.URL, IocType.DOMAIN, IocType.MD5, IocType.SHA256})

    @property
    def commercial_ok(self) -> bool:
        return True

    async def enrich(self, ioc: str, ioc_type: IocType) -> SourceResult:
        """Enrich against URLhaus."""
        if not self._auth_key:
            return SourceResult(
                source=self.name, verdict=Verdict.ERROR, detail="no_api_key", cached=False
            )

        endpoint, payload = self._build_request(ioc, ioc_type)

        try:
            async with self._limiter:
                resp = await self._client.post(endpoint, json=payload)

            if resp.status_code == 429:
                await asyncio.sleep(_RETRY_WAIT)
                async with self._limiter:
                    resp = await self._client.post(endpoint, json=payload)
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
            query_status = data.get("query_status", "")
            if query_status == "no_results":
                return SourceResult(
                    source=self.name, verdict=Verdict.UNKNOWN, detail=None, cached=False
                )

            url_status: str | None = data.get("url_status")
            threat: str | None = data.get("threat")
            return SourceResult(
                source=self.name,
                verdict=map_urlhaus_verdict(url_status=url_status, threat=threat),
                score=None,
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

    def _build_request(
        self, ioc: str, ioc_type: IocType
    ) -> tuple[str, dict[str, str]]:
        auth = self._auth_key or ""
        if ioc_type == IocType.URL:
            return _URL_EP, {"url": ioc, "auth_key": auth}
        if ioc_type == IocType.DOMAIN:
            return _HOST_EP, {"host": ioc, "auth_key": auth}
        # MD5 / SHA256 hash
        return _HASH_EP, {"md5_hash": ioc, "auth_key": auth}
