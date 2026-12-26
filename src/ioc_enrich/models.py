"""Shared data models for ioc-enrich.

All models are Pydantic v2 with strict validation.
Timestamps are always timezone-aware UTC (never naive).
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from functools import total_ordering
from typing import Any

from pydantic import BaseModel, field_validator

from ioc_enrich.ioc_detector import IocType


@total_ordering
class Verdict(str, Enum):
    """Verdict severity enum.

    Severity ordering (highest → lowest):
        MALICIOUS > SUSPICIOUS > CLEAN > UNKNOWN > ERROR

    Implements __lt__ and __eq__ so max(verdicts) returns the most severe.
    """

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    UNKNOWN = "unknown"
    ERROR = "error"

    # Severity ranks — higher number = more severe
    _severity_: int  # declaration only; populated via __new__

    def __new__(cls, value: str) -> "Verdict":
        obj = str.__new__(cls, value)
        obj._value_ = value
        return obj

    @property
    def _severity(self) -> int:
        _ranks: dict[str, int] = {
            "error": 0,
            "unknown": 1,
            "clean": 2,
            "suspicious": 3,
            "malicious": 4,
        }
        return _ranks[self.value]

    def __lt__(self, other: Any) -> bool:
        if not isinstance(other, Verdict):
            return NotImplemented
        return self._severity < other._severity

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Verdict):
            return NotImplemented
        return self._severity == other._severity

    def __le__(self, other: Any) -> bool:
        if not isinstance(other, Verdict):
            return NotImplemented
        return self._severity <= other._severity

    def __gt__(self, other: Any) -> bool:
        if not isinstance(other, Verdict):
            return NotImplemented
        return self._severity > other._severity

    def __ge__(self, other: Any) -> bool:
        if not isinstance(other, Verdict):
            return NotImplemented
        return self._severity >= other._severity

    def __hash__(self) -> int:
        return hash(self.value)


class SourceResult(BaseModel):
    """Result from a single enrichment source."""

    source: str
    verdict: Verdict
    score: float | None = None
    detail: str | None = None
    cached: bool = False

    model_config = {"frozen": True}


class EnrichmentResult(BaseModel):
    """Aggregated enrichment result for a single IOC."""

    ioc: str
    ioc_type: IocType
    sources: list[SourceResult]
    aggregate_verdict: Verdict
    enriched_at: datetime

    @field_validator("enriched_at")
    @classmethod
    def require_timezone_aware(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("enriched_at must be timezone-aware (use UTC)")
        return v

    model_config = {"frozen": True}
