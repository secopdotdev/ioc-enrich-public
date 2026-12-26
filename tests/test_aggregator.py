"""Tests for aggregator.py — per-source verdict mappings and aggregate logic."""

from ioc_enrich.aggregator import (
    aggregate,
    map_abuseipdb_verdict,
    map_malwarebazaar_verdict,
    map_otx_verdict,
    map_shodan_verdict,
    map_threatfox_verdict,
    map_urlhaus_verdict,
    map_vt_verdict,
)
from ioc_enrich.models import SourceResult, Verdict


def _sr(source: str, verdict: Verdict) -> SourceResult:
    return SourceResult(source=source, verdict=verdict, score=None, detail=None, cached=False)


# ---------------------------------------------------------------------------
# VT verdict mapping
# ---------------------------------------------------------------------------


def test_vt_malicious_5_engines() -> None:
    stats = {"malicious": 5, "suspicious": 0, "undetected": 20, "harmless": 55}
    assert map_vt_verdict(stats) == Verdict.MALICIOUS


def test_vt_malicious_3_engines() -> None:
    stats = {"malicious": 3, "suspicious": 0, "undetected": 10, "harmless": 50}
    assert map_vt_verdict(stats) == Verdict.MALICIOUS


def test_vt_suspicious_2_malicious() -> None:
    stats = {"malicious": 2, "suspicious": 0, "undetected": 10, "harmless": 50}
    assert map_vt_verdict(stats) == Verdict.SUSPICIOUS


def test_vt_suspicious_1_malicious_1_suspicious() -> None:
    stats = {"malicious": 1, "suspicious": 1, "undetected": 10, "harmless": 50}
    assert map_vt_verdict(stats) == Verdict.SUSPICIOUS


def test_vt_suspicious_zero_malicious_one_suspicious() -> None:
    stats = {"malicious": 0, "suspicious": 1, "undetected": 10, "harmless": 50}
    assert map_vt_verdict(stats) == Verdict.SUSPICIOUS


def test_vt_clean_zero_detections() -> None:
    stats = {"malicious": 0, "suspicious": 0, "undetected": 5, "harmless": 60}
    assert map_vt_verdict(stats) == Verdict.CLEAN


def test_vt_unknown_empty_dict() -> None:
    assert map_vt_verdict({}) == Verdict.UNKNOWN


def test_vt_unknown_missing_stats() -> None:
    # Missing malicious key → UNKNOWN
    assert map_vt_verdict({"harmless": 60}) == Verdict.UNKNOWN


# ---------------------------------------------------------------------------
# AbuseIPDB verdict mapping
# ---------------------------------------------------------------------------


def test_abuseipdb_malicious_score_80() -> None:
    assert map_abuseipdb_verdict(80) == Verdict.MALICIOUS


def test_abuseipdb_malicious_score_75_boundary() -> None:
    assert map_abuseipdb_verdict(75) == Verdict.MALICIOUS


def test_abuseipdb_suspicious_score_74() -> None:
    assert map_abuseipdb_verdict(74) == Verdict.SUSPICIOUS


def test_abuseipdb_suspicious_score_25_boundary() -> None:
    assert map_abuseipdb_verdict(25) == Verdict.SUSPICIOUS


def test_abuseipdb_clean_score_24() -> None:
    assert map_abuseipdb_verdict(24) == Verdict.CLEAN


def test_abuseipdb_clean_score_0() -> None:
    assert map_abuseipdb_verdict(0) == Verdict.CLEAN


def test_abuseipdb_clean_score_1() -> None:
    assert map_abuseipdb_verdict(1) == Verdict.CLEAN


# ---------------------------------------------------------------------------
# OTX verdict mapping
# ---------------------------------------------------------------------------


def test_otx_malicious_5_pulses() -> None:
    assert map_otx_verdict(5) == Verdict.MALICIOUS


def test_otx_malicious_3_pulses() -> None:
    assert map_otx_verdict(3) == Verdict.MALICIOUS


def test_otx_suspicious_2_pulses() -> None:
    assert map_otx_verdict(2) == Verdict.SUSPICIOUS


def test_otx_suspicious_1_pulse() -> None:
    assert map_otx_verdict(1) == Verdict.SUSPICIOUS


def test_otx_zero_pulses_is_unknown_not_clean() -> None:
    # Absence of OTX pulses is NOT clean — absence ≠ verified benign
    assert map_otx_verdict(0) == Verdict.UNKNOWN


# ---------------------------------------------------------------------------
# ThreatFox verdict mapping
# ---------------------------------------------------------------------------


def test_threatfox_malicious_high_confidence() -> None:
    assert map_threatfox_verdict(confidence=90, found=True) == Verdict.MALICIOUS


def test_threatfox_malicious_boundary_75() -> None:
    assert map_threatfox_verdict(confidence=75, found=True) == Verdict.MALICIOUS


def test_threatfox_suspicious_50() -> None:
    assert map_threatfox_verdict(confidence=50, found=True) == Verdict.SUSPICIOUS


def test_threatfox_suspicious_25_boundary() -> None:
    assert map_threatfox_verdict(confidence=25, found=True) == Verdict.SUSPICIOUS


def test_threatfox_unknown_low_confidence() -> None:
    assert map_threatfox_verdict(confidence=10, found=True) == Verdict.UNKNOWN


def test_threatfox_unknown_not_found() -> None:
    assert map_threatfox_verdict(confidence=0, found=False) == Verdict.UNKNOWN


# ---------------------------------------------------------------------------
# MalwareBazaar verdict mapping
# ---------------------------------------------------------------------------


def test_malwarebazaar_found_is_malicious() -> None:
    assert map_malwarebazaar_verdict(found=True) == Verdict.MALICIOUS


def test_malwarebazaar_not_found_is_unknown() -> None:
    # Not in MalwareBazaar is NOT clean
    assert map_malwarebazaar_verdict(found=False) == Verdict.UNKNOWN


# ---------------------------------------------------------------------------
# URLhaus verdict mapping
# ---------------------------------------------------------------------------


def test_urlhaus_online_with_threat_is_malicious() -> None:
    assert map_urlhaus_verdict(url_status="online", threat="malware_download") == Verdict.MALICIOUS


def test_urlhaus_offline_is_suspicious() -> None:
    assert map_urlhaus_verdict(url_status="offline", threat=None) == Verdict.SUSPICIOUS


def test_urlhaus_not_found_is_unknown() -> None:
    assert map_urlhaus_verdict(url_status=None, threat=None) == Verdict.UNKNOWN


# ---------------------------------------------------------------------------
# Shodan InternetDB verdict mapping
# ---------------------------------------------------------------------------


def test_shodan_vulns_present_is_suspicious() -> None:
    assert map_shodan_verdict(vulns=["CVE-2021-44228", "CVE-2022-0001"]) == Verdict.SUSPICIOUS


def test_shodan_no_vulns_is_clean() -> None:
    assert map_shodan_verdict(vulns=[]) == Verdict.CLEAN


# ---------------------------------------------------------------------------
# Aggregate logic
# ---------------------------------------------------------------------------


def test_aggregate_empty_is_unknown() -> None:
    assert aggregate([]) == Verdict.UNKNOWN


def test_aggregate_all_error_is_unknown() -> None:
    results = [_sr("vt", Verdict.ERROR)]
    assert aggregate(results) == Verdict.UNKNOWN


def test_aggregate_all_unknown_is_unknown() -> None:
    results = [_sr("vt", Verdict.UNKNOWN)]
    assert aggregate(results) == Verdict.UNKNOWN


def test_aggregate_error_and_unknown_is_unknown() -> None:
    results = [_sr("vt", Verdict.ERROR), _sr("abuseipdb", Verdict.UNKNOWN)]
    assert aggregate(results) == Verdict.UNKNOWN


def test_aggregate_highest_severity_malicious() -> None:
    results = [_sr("vt", Verdict.MALICIOUS), _sr("abuseipdb", Verdict.CLEAN)]
    assert aggregate(results) == Verdict.MALICIOUS


def test_aggregate_suspicious_wins_over_clean() -> None:
    results = [
        _sr("vt", Verdict.SUSPICIOUS),
        _sr("abuseipdb", Verdict.CLEAN),
        _sr("otx", Verdict.ERROR),
    ]
    assert aggregate(results) == Verdict.SUSPICIOUS


def test_aggregate_malicious_with_errors() -> None:
    results = [
        _sr("vt", Verdict.MALICIOUS),
        _sr("abuseipdb", Verdict.ERROR),
        _sr("otx", Verdict.UNKNOWN),
    ]
    assert aggregate(results) == Verdict.MALICIOUS


def test_aggregate_clean_with_errors_filtered() -> None:
    results = [_sr("vt", Verdict.CLEAN), _sr("abuseipdb", Verdict.ERROR)]
    assert aggregate(results) == Verdict.CLEAN
