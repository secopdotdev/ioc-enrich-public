"""IOC Detector and Refanger.

Pure module — stdlib only (re, ipaddress, urllib.parse).
No I/O, no network, no side effects.
"""

import ipaddress
import re
import unicodedata
from enum import Enum
from urllib.parse import urlparse, urlunparse


class IocType(str, Enum):
    """Supported IOC types, in classification priority order."""

    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

_RE_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")
_RE_HEX40 = re.compile(r"^[0-9a-fA-F]{40}$")
_RE_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")

# Strict IPv4 pattern — octets validated by ipaddress after regex pre-check
_RE_IPV4 = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")

# Domain: labels separated by dots; must have at least one dot (TLD present)
_RE_DOMAIN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)"
    r"+[a-zA-Z]{2,}$"
)

# Zero-width and other invisible unicode characters to strip
_ZERO_WIDTH_CHARS = re.compile(
    r"[​‌‍‎‏­﻿⁠]"
)


# ---------------------------------------------------------------------------
# defang
# ---------------------------------------------------------------------------


def defang(raw: str) -> str:
    """Reverse common IOC defanging techniques and return a canonical string.

    Applies in order:
    1. hxxp/hxxps scheme restoration
    2. [.] / (.) / {.} dot replacements
    3. [@] / (@) at-sign replacements
    4. Strip wrapping [ ] ( ) brackets
    5. Strip surrounding whitespace and zero-width characters
    """
    s = raw

    # 1. Scheme restoration
    s = re.sub(r"(?i)hxxps://", "https://", s)
    s = re.sub(r"(?i)hxxp://", "http://", s)

    # 2. Dot replacements (bracket styles)
    s = s.replace("[.]", ".")
    s = s.replace("(.)", ".")
    s = s.replace("{.}", ".")

    # 3. At-sign replacements
    s = s.replace("[@]", "@")
    s = s.replace("(@)", "@")

    # 4. Strip wrapping brackets (single leading/trailing [ ] ( ) only)
    if len(s) >= 2 and s[0] == "[" and s[-1] == "]":
        s = s[1:-1]
    elif len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        s = s[1:-1]

    # 5. Strip whitespace and zero-width characters
    s = _ZERO_WIDTH_CHARS.sub("", s)
    s = s.strip()

    return s


# ---------------------------------------------------------------------------
# classify
# ---------------------------------------------------------------------------


def classify(ioc: str) -> tuple[str, IocType]:
    """Classify a (pre-defanged) IOC string.

    Returns (normalized_ioc, IocType). Normalized is the input unchanged for
    most types; classification order (first match wins):
      MD5 → SHA1 → SHA256 → IPv4 → IPv6 → URL → Domain → UNKNOWN
    """
    s = ioc.strip()

    if not s:
        return s, IocType.UNKNOWN

    # Remove control characters that may cause false matches
    s = "".join(ch for ch in s if not unicodedata.category(ch).startswith("C"))

    # 1. Hash types — checked by length+hex first for performance
    if _RE_HEX32.match(s):
        return s, IocType.MD5
    if _RE_HEX40.match(s):
        return s, IocType.SHA1
    if _RE_HEX64.match(s):
        return s, IocType.SHA256

    # 2. IPv4 — regex pre-filter then ipaddress validation for octet range
    if _RE_IPV4.match(s):
        try:
            ipaddress.IPv4Address(s)
            return s, IocType.IPV4
        except ValueError:
            # Octet out of range → UNKNOWN (will fall through all classifiers)
            return s, IocType.UNKNOWN

    # 3. IPv6 — ipaddress handles all valid notations
    if ":" in s:
        try:
            ipaddress.IPv6Address(s)
            return s, IocType.IPV6
        except ValueError:
            pass

    # 4. URL — must have a supported scheme; strip query/fragment for data-exfil
    # safety: only the bare URL (scheme+authority+path) should ever leave this
    # process.  We normalize at classify-time so every downstream
    # consumer (all enrichers, reporter, JSON output) sees the clean form.
    if re.match(r"(?i)^(https?|ftp)://", s):
        parsed = urlparse(s)
        if parsed.scheme and parsed.netloc:
            clean = urlunparse(parsed._replace(query="", fragment=""))
            return clean, IocType.URL

    # 5. Domain — must match pattern and not be a bare IP
    if _RE_DOMAIN.match(s):
        return s, IocType.DOMAIN

    return s, IocType.UNKNOWN


# ---------------------------------------------------------------------------
# parse_ioc — convenience wrapper
# ---------------------------------------------------------------------------


def parse_ioc(raw: str) -> tuple[str, IocType]:
    """Defang then classify a raw IOC string.

    Returns (normalized_ioc, IocType).
    """
    normalized = defang(raw)
    return classify(normalized)
