"""Verdict aggregator.

Pure module — maps per-source raw response signals to Verdict enum values
and aggregates a list of SourceResults into a final aggregate verdict.
No I/O, no network, no side effects.
"""

from __future__ import annotations

from ioc_enrich.models import SourceResult, Verdict

# ---------------------------------------------------------------------------
# Per-source verdict mappers
# ---------------------------------------------------------------------------


def map_vt_verdict(stats: dict[str, int]) -> Verdict:
    """Map VirusTotal last_analysis_stats to Verdict.

    Rules:
    - malicious >= 3 → MALICIOUS
    - malicious >= 1 (and < 3) OR suspicious >= 1 → SUSPICIOUS
    - malicious = 0, suspicious = 0, (undetected + harmless) > 0 → CLEAN
    - Missing/empty stats → UNKNOWN
    """
    malicious = stats.get("malicious")
    suspicious = stats.get("suspicious")

    if malicious is None or suspicious is None:
        return Verdict.UNKNOWN

    if malicious >= 3:
        return Verdict.MALICIOUS
    if malicious >= 1 or suspicious >= 1:
        return Verdict.SUSPICIOUS

    undetected = stats.get("undetected", 0)
    harmless = stats.get("harmless", 0)
    if (undetected + harmless) > 0:
        return Verdict.CLEAN

    return Verdict.UNKNOWN


def map_abuseipdb_verdict(score: int) -> Verdict:
    """Map AbuseIPDB abuseConfidenceScore (0–100) to Verdict.

    Rules:
    - score >= 75 → MALICIOUS
    - 25 <= score < 75 → SUSPICIOUS
    - score < 25 → CLEAN  (includes 0 — no reports on record)
    """
    if score >= 75:
        return Verdict.MALICIOUS
    if score >= 25:
        return Verdict.SUSPICIOUS
    return Verdict.CLEAN


def map_otx_verdict(pulse_count: int) -> Verdict:
    """Map AlienVault OTX pulse_info.count to Verdict.

    Rules:
    - count >= 3 → MALICIOUS
    - 1 <= count < 3 → SUSPICIOUS
    - count = 0 → UNKNOWN  (absence ≠ clean)
    """
    if pulse_count >= 3:
        return Verdict.MALICIOUS
    if pulse_count >= 1:
        return Verdict.SUSPICIOUS
    return Verdict.UNKNOWN


def map_threatfox_verdict(confidence: int, found: bool) -> Verdict:
    """Map ThreatFox confidence_level to Verdict.

    Rules:
    - not found → UNKNOWN
    - confidence >= 75 → MALICIOUS
    - 25 <= confidence < 75 → SUSPICIOUS
    - confidence > 0 and < 25 → UNKNOWN (low confidence; treat conservatively)
    - confidence = 0 → UNKNOWN
    """
    if not found:
        return Verdict.UNKNOWN
    if confidence >= 75:
        return Verdict.MALICIOUS
    if confidence >= 25:
        return Verdict.SUSPICIOUS
    return Verdict.UNKNOWN


def map_malwarebazaar_verdict(found: bool) -> Verdict:
    """Map MalwareBazaar query_status to Verdict.

    Rules:
    - found (query_status = ok) → MALICIOUS (presence = confirmed malware)
    - not found (hash_not_found) → UNKNOWN (not proven clean)
    """
    return Verdict.MALICIOUS if found else Verdict.UNKNOWN


def map_urlhaus_verdict(url_status: str | None, threat: str | None) -> Verdict:
    """Map URLhaus url_status + threat fields to Verdict.

    Rules:
    - url_status = 'online' AND threat present → MALICIOUS
    - url_status = 'offline' (was listed; may be taken down) → SUSPICIOUS
    - not found (url_status is None) → UNKNOWN
    """
    if url_status == "online" and threat:
        return Verdict.MALICIOUS
    if url_status == "offline":
        return Verdict.SUSPICIOUS
    return Verdict.UNKNOWN


def map_shodan_verdict(vulns: list[str]) -> Verdict:
    """Map Shodan InternetDB vulns list to Verdict.

    Rules:
    - vulns non-empty → SUSPICIOUS (known CVEs on open ports)
    - vulns empty → CLEAN (no known vulns; ports listed as context)
    Note: IP not in Shodan DB → UNKNOWN (handled by enricher, not here)
    """
    return Verdict.SUSPICIOUS if vulns else Verdict.CLEAN


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------


def aggregate(results: list[SourceResult]) -> Verdict:
    """Aggregate a list of SourceResults into a single Verdict.

    Algorithm:
    1. Filter out ERROR and UNKNOWN results (non-actionable)
    2. If nothing remains → UNKNOWN (all sources failed or returned no signal)
    3. Return max() by severity from the filtered set
    """
    actionable = [r for r in results if r.verdict not in (Verdict.ERROR, Verdict.UNKNOWN)]
    if not actionable:
        return Verdict.UNKNOWN
    return max(r.verdict for r in actionable)
