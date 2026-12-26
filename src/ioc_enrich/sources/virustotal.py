"""VirusTotal v3 enricher.

Template implementation — all other enrichers follow this same pattern.

Commercial-use note: VirusTotal free API key PROHIBITS commercial use.
commercial_ok = False; this source is removed when --commercial-safe is active.

Data-exfil rule: URL query strings and fragments are stripped at IOC
classification time (ioc_detector.classify), so all IOCs arriving here are
already sanitized.
"""

from __future__ import annotations

import asyncio
import base64

import httpx

from ioc_enrich.aggregator import map_vt_verdict
from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import SourceResult, Verdict
from ioc_enrich.rate_limiter import get_limiter

_VT_BASE = "https://www.virustotal.com/api/v3"
_RETRY_WAIT = 10  # seconds to wait after a 429 before retrying


class VirusTotalEnricher:
    """VirusTotal v3 enricher.

    Implements the Source protocol (duck-typed; no explicit inherit needed
    since Protocol is structural).
    """

    def __init__(
        self,
        api_key: str | None,
        http_client: httpx.AsyncClient,
    ) -> None:
        self._api_key = api_key
        self._client = http_client
        self._limiter = get_limiter("virustotal")

    @property
    def name(self) -> str:
        return "virustotal"

    @property
    def supported_types(self) -> frozenset[IocType]:
        return frozenset(
            {IocType.IPV4, IocType.IPV6, IocType.DOMAIN, IocType.URL,
             IocType.MD5, IocType.SHA1, IocType.SHA256}
        )

    @property
    def commercial_ok(self) -> bool:
        return False  # VT free key — commercial use PROHIBITED by ToS

    async def enrich(self, ioc: str, ioc_type: IocType) -> SourceResult:
        """Enrich a single IOC against VirusTotal v3.

        Never raises — all exceptions are caught and returned as ERROR.
        """
        if not self._api_key:
            return SourceResult(
                source=self.name,
                verdict=Verdict.ERROR,
                detail="no_api_key",
                cached=False,
            )

        try:
            url = self._build_url(ioc, ioc_type)
        except ValueError as exc:
            return SourceResult(
                source=self.name,
                verdict=Verdict.ERROR,
                detail=f"unsupported_type:{exc}",
                cached=False,
            )

        headers = {"x-apikey": self._api_key}

        try:
            async with self._limiter:
                resp = await self._client.get(url, headers=headers)

            if resp.status_code == 429:
                # Single retry with 10s backoff
                await asyncio.sleep(_RETRY_WAIT)
                async with self._limiter:
                    resp = await self._client.get(url, headers=headers)
                if resp.status_code == 429:
                    return SourceResult(
                        source=self.name,
                        verdict=Verdict.ERROR,
                        detail="rate_limited",
                        cached=False,
                    )

            if resp.status_code >= 500:
                return SourceResult(
                    source=self.name,
                    verdict=Verdict.ERROR,
                    detail=f"server_error:{resp.status_code}",
                    cached=False,
                )

            if resp.status_code not in (200, 404):
                return SourceResult(
                    source=self.name,
                    verdict=Verdict.ERROR,
                    detail=f"http_error:{resp.status_code}",
                    cached=False,
                )

            if resp.status_code == 404:
                return SourceResult(
                    source=self.name,
                    verdict=Verdict.UNKNOWN,
                    detail="not_found",
                    cached=False,
                )

            data = resp.json()
            try:
                stats = data["data"]["attributes"]["last_analysis_stats"]
            except (KeyError, TypeError):
                return SourceResult(
                    source=self.name,
                    verdict=Verdict.ERROR,
                    detail="schema_mismatch:last_analysis_stats",
                    cached=False,
                )

            verdict = map_vt_verdict(stats)
            malicious = stats.get("malicious", 0)
            return SourceResult(
                source=self.name,
                verdict=verdict,
                score=float(malicious),
                detail=None,
                cached=False,
            )

        except httpx.TimeoutException:
            return SourceResult(
                source=self.name,
                verdict=Verdict.ERROR,
                detail="timeout",
                cached=False,
            )
        except httpx.ConnectError:
            return SourceResult(
                source=self.name,
                verdict=Verdict.ERROR,
                detail="connection_error",
                cached=False,
            )
        except Exception as exc:  # noqa: BLE001
            return SourceResult(
                source=self.name,
                verdict=Verdict.ERROR,
                detail=f"unexpected:{type(exc).__name__}",
                cached=False,
            )

    def _build_url(self, ioc: str, ioc_type: IocType) -> str:
        """Build the VT v3 endpoint URL for the given IOC type.

        The ioc is already sanitized (query/fragment stripped) by
        ioc_detector.classify().
        """
        if ioc_type in (IocType.IPV4, IocType.IPV6):
            return f"{_VT_BASE}/ip_addresses/{ioc}"
        if ioc_type == IocType.DOMAIN:
            return f"{_VT_BASE}/domains/{ioc}"
        if ioc_type in (IocType.MD5, IocType.SHA1, IocType.SHA256):
            return f"{_VT_BASE}/files/{ioc}"
        if ioc_type == IocType.URL:
            url_id = base64.urlsafe_b64encode(ioc.encode()).rstrip(b"=").decode()
            return f"{_VT_BASE}/urls/{url_id}"
        raise ValueError(f"IocType {ioc_type!r} not supported by VirusTotal enricher")
