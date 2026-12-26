"""Source protocol definition.

All enricher implementations must satisfy this protocol.
Enrichers MUST NOT raise out of enrich() — all exceptions are caught
internally and returned as SourceResult(verdict=ERROR).
"""

from __future__ import annotations

from typing import Protocol

from ioc_enrich.ioc_detector import IocType
from ioc_enrich.models import SourceResult


class Source(Protocol):
    """Protocol for all IOC enrichment sources."""

    @property
    def name(self) -> str:
        """Unique source identifier (kebab-case, e.g. 'virustotal')."""
        ...

    @property
    def supported_types(self) -> frozenset[IocType]:
        """IOC types this source can enrich."""
        ...

    @property
    def commercial_ok(self) -> bool:
        """True if this source may be used in commercial workflows.

        When False, the source is removed from the enabled set if
        --commercial-safe is active.
        """
        ...

    async def enrich(self, ioc: str, ioc_type: IocType) -> SourceResult:
        """Enrich a single IOC and return a SourceResult.

        Must never raise — any exception must be caught internally and
        returned as SourceResult(verdict=Verdict.ERROR, detail=str(exc)).
        """
        ...
