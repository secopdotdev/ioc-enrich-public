"""Tests for ioc_detector — defang and classification. Write these BEFORE the implementation."""

from ioc_enrich.ioc_detector import IocType, classify, defang, parse_ioc

# ---------------------------------------------------------------------------
# defang tests
# ---------------------------------------------------------------------------


def test_defang_hxxp() -> None:
    assert defang("hxxp://evil.com") == "http://evil.com"


def test_defang_hxxps() -> None:
    assert defang("hxxps://evil[.]com/path") == "https://evil.com/path"


def test_defang_dot_square_brackets() -> None:
    assert defang("evil[.]com") == "evil.com"


def test_defang_dot_parens() -> None:
    assert defang("evil(.)com") == "evil.com"


def test_defang_dot_curly() -> None:
    assert defang("evil{.}com") == "evil.com"


def test_defang_ip_square_brackets() -> None:
    assert defang("192[.]168[.]1[.]1") == "192.168.1.1"


def test_defang_at_square_brackets() -> None:
    assert defang("user[@]evil.com") == "user@evil.com"


def test_defang_at_parens() -> None:
    assert defang("user(@)evil.com") == "user@evil.com"


def test_defang_wrapping_brackets_square() -> None:
    assert defang("[evil.com]") == "evil.com"


def test_defang_wrapping_brackets_parens() -> None:
    assert defang("(evil.com)") == "evil.com"


def test_defang_strip_whitespace() -> None:
    assert defang("  evil.com  ") == "evil.com"


def test_defang_zero_width_chars() -> None:
    # zero-width space U+200B
    assert defang("​evil.com​") == "evil.com"


def test_defang_multiple_replacements() -> None:
    # Verify chaining works
    assert defang("hxxps://192[.]168[.]1[.]1/path") == "https://192.168.1.1/path"


# ---------------------------------------------------------------------------
# classify — hash types
# ---------------------------------------------------------------------------


def test_classify_md5() -> None:
    # EICAR MD5
    assert classify("44d88612fea8a8f36de82e1278abb02f")[1] == IocType.MD5


def test_classify_sha1() -> None:
    assert classify("a" * 40)[1] == IocType.SHA1


def test_classify_sha256() -> None:
    assert classify("a" * 64)[1] == IocType.SHA256


def test_classify_not_md5_non_hex() -> None:
    # 32 chars but not valid hex (contains 'z')
    assert classify("z" * 32)[1] == IocType.UNKNOWN


def test_classify_not_md5_wrong_length() -> None:
    assert classify("a" * 31)[1] == IocType.UNKNOWN


def test_classify_mixed_case_md5() -> None:
    assert classify("44D88612FEA8A8F36DE82E1278ABB02F")[1] == IocType.MD5


# ---------------------------------------------------------------------------
# classify — IP types
# ---------------------------------------------------------------------------


def test_classify_ipv4_google_dns() -> None:
    assert classify("8.8.8.8")[1] == IocType.IPV4


def test_classify_ipv4_private() -> None:
    assert classify("192.168.1.1")[1] == IocType.IPV4


def test_classify_ipv4_octet_out_of_range() -> None:
    assert classify("192.168.1.256")[1] == IocType.UNKNOWN


def test_classify_ipv4_all_zeros() -> None:
    assert classify("0.0.0.0")[1] == IocType.IPV4  # noqa: S104


def test_classify_ipv4_broadcast() -> None:
    assert classify("255.255.255.255")[1] == IocType.IPV4


def test_classify_ipv4_999() -> None:
    assert classify("999.999.999.999")[1] == IocType.UNKNOWN


def test_classify_ipv6_loopback() -> None:
    assert classify("::1")[1] == IocType.IPV6


def test_classify_ipv6_full() -> None:
    assert classify("2001:db8::1")[1] == IocType.IPV6


def test_classify_ipv6_full_expanded() -> None:
    assert classify("2001:0db8:0000:0000:0000:0000:0000:0001")[1] == IocType.IPV6


# ---------------------------------------------------------------------------
# classify — URL
# ---------------------------------------------------------------------------


def test_classify_url_https() -> None:
    assert classify("https://evil.com/payload")[1] == IocType.URL


def test_classify_url_http() -> None:
    assert classify("http://malware.example.com/dropper")[1] == IocType.URL


def test_classify_url_ftp() -> None:
    assert classify("ftp://files.example.com/malware.exe")[1] == IocType.URL


def test_classify_url_with_path_and_query() -> None:
    assert classify("https://evil.com/path?token=abc")[1] == IocType.URL


def test_classify_url_strips_query_string() -> None:
    """Data-exfil rule: query params must be stripped at classify time."""
    ioc, ioc_type = classify("https://evil.com/payload?token=secret&session=abc123")
    assert ioc_type == IocType.URL
    assert ioc == "https://evil.com/payload"
    assert "token" not in ioc
    assert "secret" not in ioc


def test_classify_url_strips_fragment() -> None:
    ioc, _ = classify("https://evil.com/page#section")
    assert "#" not in ioc
    assert ioc == "https://evil.com/page"


def test_classify_url_strips_query_and_fragment() -> None:
    ioc, _ = classify("https://evil.com/path?a=1&b=2#anchor")
    assert ioc == "https://evil.com/path"


# ---------------------------------------------------------------------------
# classify — Domain
# ---------------------------------------------------------------------------


def test_classify_domain_simple() -> None:
    assert classify("evil.com")[1] == IocType.DOMAIN


def test_classify_domain_subdomain() -> None:
    assert classify("malware.evil.com")[1] == IocType.DOMAIN


def test_classify_domain_abc_def_ghi() -> None:
    # Valid domain structure
    assert classify("abc.def.ghi")[1] == IocType.DOMAIN


def test_classify_domain_no_tld() -> None:
    # Single label — no TLD
    assert classify("example")[1] == IocType.UNKNOWN


def test_classify_domain_gibberish() -> None:
    assert classify("notanioc!!??")[1] == IocType.UNKNOWN


# ---------------------------------------------------------------------------
# classify — UNKNOWN edge cases
# ---------------------------------------------------------------------------


def test_classify_empty_string() -> None:
    assert classify("")[1] == IocType.UNKNOWN


def test_classify_whitespace_only() -> None:
    assert classify("   ")[1] == IocType.UNKNOWN


# ---------------------------------------------------------------------------
# parse_ioc — combined defang + classify
# ---------------------------------------------------------------------------


def test_parse_ioc_defanged_ip() -> None:
    ioc, ioc_type = parse_ioc("192[.]168[.]1[.]1")
    assert ioc == "192.168.1.1"
    assert ioc_type == IocType.IPV4


def test_parse_ioc_defanged_url() -> None:
    ioc, ioc_type = parse_ioc("hxxps://evil[.]com/payload")
    assert ioc == "https://evil.com/payload"
    assert ioc_type == IocType.URL


def test_parse_ioc_defanged_domain() -> None:
    ioc, ioc_type = parse_ioc("evil[.]com")
    assert ioc == "evil.com"
    assert ioc_type == IocType.DOMAIN


def test_parse_ioc_returns_normalized() -> None:
    # parse_ioc should return the normalized (defanged) IOC
    ioc, _ = parse_ioc("hxxp://evil[.]com")
    assert ioc == "http://evil.com"


def test_parse_ioc_url_strips_query_params() -> None:
    """parse_ioc must strip query/fragment from URLs for data-exfil protection."""
    ioc, ioc_type = parse_ioc("https://evil.com/drop?token=abc&ref=phish")
    assert ioc_type == IocType.URL
    assert ioc == "https://evil.com/drop"
    assert "token" not in ioc


def test_parse_ioc_defanged_url_with_query_stripped() -> None:
    """Defang + classify pipeline strips query params from defanged URLs."""
    ioc, ioc_type = parse_ioc("hxxps://evil[.]com/payload?malware=true")
    assert ioc_type == IocType.URL
    assert ioc == "https://evil.com/payload"
