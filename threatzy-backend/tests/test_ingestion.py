"""
Tests for OSINT feed parsers and ingestion pipeline.
"""
import pytest

from app.ingestion.aggregator import (
    _parse_linelist,
    _parse_cidr_list,
    _parse_urlhaus_csv,
    _parse_phishtank_csv,
    _parse_hostfile,
    _parse_threatfox_csv,
    _run_ip_feed,
    _run_url_feed,
    _run_domain_feed,
    _deduplicate,
    _merge_cidr_blocks,
    _is_whitelisted_ip,
    _is_whitelisted_domain,
    _is_valid_domain,
    _is_ip,
    _is_cidr,
    RawIOC,
)
from app.utils.cidr_utils import merge_cidr_blocks


# ═══════════════════════════════════════════════════════════
# Line-list parser
# ═══════════════════════════════════════════════════════════
class TestParseLinelist:
    def test_basic_lines(self):
        raw = "# comment\n1.2.3.4\n; comment\n5.6.7.8\n\n"
        result = _parse_linelist(raw)
        assert result == ["1.2.3.4", "5.6.7.8"]

    def test_inline_comments(self):
        raw = "1.2.3.4 # some note\n5.6.7.8 ; another note\n"
        result = _parse_linelist(raw)
        assert result == ["1.2.3.4", "5.6.7.8"]


# ═══════════════════════════════════════════════════════════
# CIDR list parser (Spamhaus style)
# ═══════════════════════════════════════════════════════════
class TestParseCidrList:
    def test_spamhaus_format(self):
        raw = """; Spamhaus DROP List
; Last Updated: 2025-01-01

1.10.16.0/20 ; SBL123456
5.34.242.0/23 ; SBL654321
"""
        result = _parse_cidr_list(raw)
        assert len(result) == 2
        assert "1.10.16.0/20" in result[0]
        assert "5.34.242.0/23" in result[1]


# ═══════════════════════════════════════════════════════════
# URLhaus CSV parser
# ═══════════════════════════════════════════════════════════
class TestParseUrlhausCsv:
    def test_parses_urls(self):
        raw = """# URLhaus CSV
# id,dateadded,url,url_status,...
"1","2025-01-01","http://evil.com/malware.exe","online","","malware","tag1","link","reporter"
"2","2025-01-01","http://192.168.1.1/payload","online","","malware","tag2","link","reporter"
"""
        result = _parse_urlhaus_csv(raw)
        assert len(result) == 2
        assert result[0]["url"] == "http://evil.com/malware.exe"


# ═══════════════════════════════════════════════════════════
# Hostfile parser
# ═══════════════════════════════════════════════════════════
class TestParseHostfile:
    def test_hostfile_format(self):
        raw = """# hostfile
127.0.0.1 evil.com
0.0.0.0 bad.org
"""
        result = _parse_hostfile(raw)
        assert "evil.com" in result
        assert "bad.org" in result


# ═══════════════════════════════════════════════════════════
# Whitelisting
# ═══════════════════════════════════════════════════════════
class TestWhitelisting:
    def test_rfc1918_whitelisted(self):
        assert _is_whitelisted_ip("192.168.1.1") is True
        assert _is_whitelisted_ip("10.0.0.1") is True
        assert _is_whitelisted_ip("172.16.0.1") is True

    def test_public_ip_not_whitelisted(self):
        assert _is_whitelisted_ip("8.8.8.8") is False

    def test_safe_domain_whitelisted(self):
        assert _is_whitelisted_domain("google.com") is True
        assert _is_whitelisted_domain("sub.google.com") is True

    def test_unsafe_domain_not_whitelisted(self):
        assert _is_whitelisted_domain("evil.com") is False


# ═══════════════════════════════════════════════════════════
# IP / Domain / CIDR detection
# ═══════════════════════════════════════════════════════════
class TestDetection:
    def test_is_ip(self):
        assert _is_ip("1.2.3.4") is True
        assert _is_ip("not-an-ip") is False

    def test_is_cidr(self):
        assert _is_cidr("1.2.3.0/24") is True
        assert _is_cidr("1.2.3.4") is False

    def test_is_valid_domain(self):
        assert _is_valid_domain("evil.com") is True
        assert _is_valid_domain("not a domain") is False


# ═══════════════════════════════════════════════════════════
# Deduplication
# ═══════════════════════════════════════════════════════════
class TestDeduplication:
    def test_merge_sources(self):
        iocs = [
            RawIOC(value="1.2.3.4", ioc_type="ip", severity="medium", source="feed_a"),
            RawIOC(value="1.2.3.4", ioc_type="ip", severity="high", source="feed_b"),
        ]
        result = _deduplicate(iocs)
        assert len(result) == 1
        assert "feed_a" in result[0].source
        assert "feed_b" in result[0].source
        assert result[0].severity == "high"  # highest wins


# ═══════════════════════════════════════════════════════════
# CIDR Merging
# ═══════════════════════════════════════════════════════════
class TestCidrMerge:
    def test_merge_adjacent(self):
        cidrs = ["192.168.1.0/25", "192.168.1.128/25"]
        merged = merge_cidr_blocks(cidrs)
        assert merged == ["192.168.1.0/24"]

    def test_merge_overlapping(self):
        cidrs = ["10.0.0.0/8", "10.1.0.0/16"]
        merged = merge_cidr_blocks(cidrs)
        assert merged == ["10.0.0.0/8"]

    def test_no_merge_disjoint(self):
        cidrs = ["192.168.0.0/24", "10.0.0.0/24"]
        merged = merge_cidr_blocks(cidrs)
        assert len(merged) == 2

    def test_skip_malformed(self):
        cidrs = ["192.168.1.0/24", "not-a-cidr", "10.0.0.0/8"]
        merged = merge_cidr_blocks(cidrs)
        assert len(merged) == 2
