"""Unit tests cho Module M3: Tra cứu hạ tầng mạng và đăng ký tên miền (DNS & RDAP)
Tác giả: Thùy Linh (TV3 - Security & Infrastructure)
Đồ án: PhishVN Guard

Kiểm thử toàn diện:
1. DNS A/NS/MX/AAAA/TTL thành công và xử lý lỗi (NXDOMAIN, NoAnswer, Timeout).
2. RDAP chuẩn RFC 7483 thành công, thiếu trường, 404 Not Found, 429 Rate Limited, Timeout.
3. Bộ nhớ đệm TTL Cache (hit, expired, clear, max_size).
4. Khả năng tuần tự hóa JSON và tính ổn định của cấu trúc dữ liệu.
5. Kiểm tra phòng chống SSRF (localhost, private IP, invalid hostname).
6. Adapter tương thích hợp đồng API (contracts/api-contract.json) và CachedInfrastructureProvider.
7. Tương thích ngược với hàm lookup() cho security/features.py.
"""

from __future__ import annotations

import json
from pathlib import Path
import time
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver
import httpx
import jsonschema
import pytest

from security.domain_info import (
    CachedInfrastructureProvider,
    DomainInfoCache,
    extract_hostname,
    get_domain_info,
    is_ip_or_private,
    is_safe_redirect_target,
    lookup,
    query_dns,
    query_rdap,
    safe_fetch_rdap,
    to_api_contract_format,
    validate_domain_name,
)


# -----------------------------------------------------------------------------
# 1. TEST XỬ LÝ VÀ CHUẨN HÓA HOSTNAME, CHỐNG SSRF
# -----------------------------------------------------------------------------
def test_extract_hostname():
    assert extract_hostname("https://example.com/path?arg=1#frag") == "example.com"
    assert extract_hostname("http://sub.domain.vn:8080/login") == "sub.domain.vn"
    assert extract_hostname("EXAMPLE.COM.") == "example.com"
    assert extract_hostname("  google.com/  ") == "google.com"
    assert extract_hostname("") == ""


def test_is_ip_or_private():
    # Localhost / local domain
    blocked, reason = is_ip_or_private("localhost")
    assert blocked is True
    assert reason == "LOCALHOST_BLOCKED"

    # Loopback IP
    blocked, reason = is_ip_or_private("127.0.0.1")
    assert blocked is True
    assert reason == "IP_LOOPBACK_BLOCKED"

    # Private IP range (RFC 1918)
    blocked, reason = is_ip_or_private("192.168.1.1")
    assert blocked is True
    assert reason == "IP_PRIVATE_BLOCKED"

    blocked, reason = is_ip_or_private("10.0.0.5")
    assert blocked is True
    assert reason == "IP_PRIVATE_BLOCKED"

    # Link-local
    blocked, reason = is_ip_or_private("169.254.1.1")
    assert blocked is True
    assert reason == "IP_LINK_LOCAL_BLOCKED"

    # Public IP
    blocked, reason = is_ip_or_private("8.8.8.8")
    assert blocked is False
    assert reason == "IS_PUBLIC_IP"

    # Tên miền bình thường
    blocked, reason = is_ip_or_private("google.com")
    assert blocked is False
    assert reason is None


def test_validate_domain_name():
    is_valid, reason = validate_domain_name("example.com")
    assert is_valid is True
    assert reason is None

    is_valid, reason = validate_domain_name("sub-domain.bank.com.vn")
    assert is_valid is True

    # Chặn localhost
    is_valid, reason = validate_domain_name("localhost")
    assert is_valid is False
    assert reason == "LOCALHOST_BLOCKED"

    # Chặn IP nội bộ
    is_valid, reason = validate_domain_name("192.168.0.1")
    assert is_valid is False

    # Tên miền có ký tự không hợp lệ
    is_valid, reason = validate_domain_name("invalid_domain!.com")
    assert is_valid is False
    assert reason == "INVALID_DOMAIN_SYNTAX"


# -----------------------------------------------------------------------------
# 2. TEST DNS QUERIES (A, NS, MX, AAAA, TTL) DÙNG MOCK DNSPYTHON
# -----------------------------------------------------------------------------
class MockAnswer:
    def __init__(self, items, ttl=300):
        self.items = items
        self.rrset = MagicMock()
        self.rrset.ttl = ttl

    def __iter__(self):
        return iter(self.items)


class MockMXItem:
    def __init__(self, preference, exchange):
        self.preference = preference
        self.exchange = exchange


@patch("dns.resolver.Resolver")
def test_dns_query_success_mock(mock_resolver_cls):
    mock_resolver = MagicMock()
    mock_resolver_cls.return_value = mock_resolver

    def mock_resolve(domain, rtype, lifetime=None):
        if rtype == "A":
            return MockAnswer(["93.184.216.34"], ttl=120)
        elif rtype == "AAAA":
            return MockAnswer(["2606:2800:220:1:248:1893:25c8:1946"], ttl=120)
        elif rtype == "NS":
            return MockAnswer(["a.iana-servers.net.", "b.iana-servers.net."], ttl=120)
        elif rtype == "MX":
            return MockAnswer([MockMXItem(10, "mail.example.com.")], ttl=120)
        raise dns.resolver.NoAnswer()

    mock_resolver.resolve.side_effect = mock_resolve

    res = query_dns("example.com", timeout=2.0)
    assert res["status"] == "success"
    assert res["error"] is None
    assert "93.184.216.34" in res["a"]
    assert "2606:2800:220:1:248:1893:25c8:1946" in res["aaaa"]
    assert "a.iana-servers.net" in res["ns"]
    assert "mail.example.com" in res["mx"]
    assert res["ttl"] == 120


@patch("dns.resolver.Resolver")
def test_dns_query_nxdomain_mock(mock_resolver_cls):
    mock_resolver = MagicMock()
    mock_resolver_cls.return_value = mock_resolver
    mock_resolver.resolve.side_effect = dns.resolver.NXDOMAIN()

    res = query_dns("nonexistent-domain.com", timeout=2.0)
    assert res["status"] == "nxdomain"
    assert "NXDOMAIN" in res["error"]
    assert res["a"] == []
    assert res["ns"] == []
    assert res["mx"] == []


@patch("dns.resolver.Resolver")
def test_dns_query_no_answer_mock(mock_resolver_cls):
    mock_resolver = MagicMock()
    mock_resolver_cls.return_value = mock_resolver
    mock_resolver.resolve.side_effect = dns.resolver.NoAnswer()

    res = query_dns("example.com", timeout=2.0)
    assert res["status"] == "no_answer"
    assert res["a"] == []


@patch("dns.resolver.Resolver")
def test_dns_query_timeout_mock(mock_resolver_cls):
    mock_resolver = MagicMock()
    mock_resolver_cls.return_value = mock_resolver
    mock_resolver.resolve.side_effect = dns.resolver.Timeout()

    res = query_dns("slow-domain.com", timeout=2.0)
    assert res["status"] == "timeout"
    assert "DNS_TIMEOUT" in res["error"]


def test_dns_query_blocked_domain():
    res = query_dns("127.0.0.1", timeout=2.0)
    assert res["status"] == "skipped"
    assert res["error"] == "IP_LOOPBACK_BLOCKED"


# -----------------------------------------------------------------------------
# 3. TEST RDAP QUERIES CHUẨN RFC 7483 (SUCCESS, MISSING FIELDS, 404, TIMEOUT, 429)
# -----------------------------------------------------------------------------
MOCK_RDAP_EXAMPLE_RESPONSE = {
    "objectClassName": "domain",
    "handle": "2336799_DOMAIN_COM-VRSN",
    "ldhName": "EXAMPLE.COM",
    "status": ["client delete prohibited", "client transfer prohibited"],
    "entities": [
        {
            "roles": ["registrar"],
            "vcardArray": [
                "vcard",
                [
                    ["version", {}, "text", "4.0"],
                    ["fn", {}, "text", "Internet Assigned Numbers Authority"],
                ],
            ],
        }
    ],
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2026-08-14T08:01:43Z"},
    ],
    "nameservers": [
        {"ldhName": "a.iana-servers.net"},
        {"ldhName": "b.iana-servers.net"},
    ],
}


@patch("security.domain_info.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))])
@patch("security.domain_info._RDAP_LIB_AVAILABLE", False)
@patch("httpx.Client.stream")
def test_rdap_query_success_mock(mock_http_stream, mock_getaddrinfo):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.iter_raw.return_value = [json.dumps(MOCK_RDAP_EXAMPLE_RESPONSE).encode("utf-8")]
    mock_resp.headers = {}
    mock_http_stream.return_value.__enter__.return_value = mock_resp

    res = query_rdap("example.com", timeout=2.0)
    assert res["status"] == "success"
    assert res["domain"] == "example.com"
    assert res["registrar"] == "Internet Assigned Numbers Authority"
    assert res["created_at"] == "1995-08-14T04:00:00Z"
    assert res["expires_at"] == "2027-08-13T04:00:00Z"
    assert res["updated_at"] == "2026-08-14T08:01:43Z"
    assert res["domain_age_days"] is not None
    assert res["domain_age_days"] > 10000
    assert "a.iana-servers.net" in res["nameservers"]
    assert "client transfer prohibited" in res["domain_status"]
    assert res["error"] is None


@patch("security.domain_info.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))])
@patch("security.domain_info._RDAP_LIB_AVAILABLE", False)
@patch("httpx.Client.stream")
def test_rdap_query_missing_fields_mock(mock_http_stream, mock_getaddrinfo):
    # RDAP trả về kết quả 200 nhưng rỗng các trường tùy chọn
    minimal_rdap = {
        "ldhName": "MINIMAL.COM",
        "entities": [],
        "events": [],
    }
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.iter_raw.return_value = [json.dumps(minimal_rdap).encode("utf-8")]
    mock_resp.headers = {}
    mock_http_stream.return_value.__enter__.return_value = mock_resp

    res = query_rdap("minimal.com", timeout=2.0)
    assert res["status"] == "success"
    assert res["domain"] == "minimal.com"
    assert res["registrar"] is None
    assert res["created_at"] is None
    assert res["expires_at"] is None
    assert res["domain_age_days"] is None
    assert res["nameservers"] == []
    assert res["domain_status"] == []


@patch("security.domain_info.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))])
@patch("security.domain_info._RDAP_LIB_AVAILABLE", False)
@patch("httpx.Client.stream")
def test_rdap_query_not_found_404_mock(mock_http_stream, mock_getaddrinfo):
    mock_resp = MagicMock()
    mock_resp.status_code = 404
    mock_http_stream.return_value.__enter__.return_value = mock_resp

    res = query_rdap("not-registered-domain-12345.com", timeout=2.0)
    assert res["status"] == "not_found"
    assert res["error"] == "RDAP_404_NOT_FOUND"
    assert res["registrar"] is None


@patch("security.domain_info.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))])
@patch("security.domain_info._RDAP_LIB_AVAILABLE", False)
@patch("httpx.Client.stream")
def test_rdap_query_timeout_mock(mock_http_stream, mock_getaddrinfo):
    mock_http_stream.return_value.__enter__.side_effect = httpx.TimeoutException("RDAP connect timeout")

    res = query_rdap("timeout-domain.com", timeout=2.0)
    assert res["status"] == "timeout"
    assert res["error"] == "RDAP_QUERY_TIMEOUT"


@patch("security.domain_info.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))])
@patch("security.domain_info._RDAP_LIB_AVAILABLE", False)
@patch("httpx.Client.stream")
def test_rdap_query_rate_limited_429_mock(mock_http_stream, mock_getaddrinfo):
    mock_resp = MagicMock()
    mock_resp.status_code = 429
    mock_http_stream.return_value.__enter__.return_value = mock_resp

    res = query_rdap("busy-domain.com", timeout=2.0)
    assert res["status"] == "rate_limited"
    assert res["error"] == "RDAP_429_RATE_LIMITED"


def test_rdap_query_blocked_ssrf():
    res = query_rdap("127.0.0.1", timeout=2.0)
    assert res["status"] == "skipped"
    assert res["error"] == "IP_LOOPBACK_BLOCKED"


# -----------------------------------------------------------------------------
# 4. TEST TTL CACHE CẤU HÌNH ĐƯỢC
# -----------------------------------------------------------------------------
def test_ttl_cache_hit_and_expiry():
    cache = DomainInfoCache(default_ttl=0.2, max_size=5)

    data = {"domain": "cached-test.com", "val": 123}
    cache.set("cached-test.com", data)

    # 1. Cache hit ngay lập tức
    hit = cache.get("cached-test.com")
    assert hit is not None
    assert hit["val"] == 123

    # Cache case-insensitive
    hit_upper = cache.get("CACHED-TEST.COM")
    assert hit_upper is not None
    assert hit_upper["val"] == 123

    # 2. Hết hạn TTL
    time.sleep(0.25)
    expired = cache.get("cached-test.com")
    assert expired is None


def test_ttl_cache_max_size_eviction():
    cache = DomainInfoCache(default_ttl=10.0, max_size=2)
    cache.set("d1.com", {"d": 1})
    cache.set("d2.com", {"d": 2})
    cache.set("d3.com", {"d": 3})

    # d1.com cũ nhất bị loại bỏ vì max_size=2
    assert cache.get("d1.com") is None
    assert cache.get("d2.com") is not None
    assert cache.get("d3.com") is not None


# -----------------------------------------------------------------------------
# 5. TEST TUẦN TỰ HÓA JSON VÀ TÍNH ỔN ĐỊNH CỦA SCHEMA
# -----------------------------------------------------------------------------
@patch("security.domain_info.query_dns")
@patch("security.domain_info.query_rdap")
@patch("security.domain_info.query_asn")
@patch("security.domain_info.query_tls_cert")
def test_json_serializability_and_stable_schema(
    mock_tls, mock_asn, mock_rdap, mock_dns
):
    mock_dns.return_value = {
        "a": ["1.1.1.1"],
        "aaaa": [],
        "ns": ["ns.example.com"],
        "mx": ["mail.example.com"],
        "ttl": 300,
        "status": "success",
        "error": None,
    }
    mock_rdap.return_value = {
        "status": "success",
        "domain": "example.com",
        "registrar": "Example Registrar",
        "created_at": "2020-01-01T00:00:00Z",
        "expires_at": "2030-01-01T00:00:00Z",
        "updated_at": "2024-01-01T00:00:00Z",
        "domain_age_days": 1500,
        "nameservers": ["ns.example.com"],
        "domain_status": ["active"],
        "error": None,
    }
    mock_asn.return_value = {
        "asn": 13335,
        "as_org": "Cloudflare",
        "country": "US",
        "status": "success",
        "error": None,
    }
    mock_tls.return_value = {
        "issuer": "DigiCert",
        "not_before": "2024-01-01T00:00:00Z",
        "cert_age_days": 100,
        "status": "success",
        "error": None,
    }

    test_cache = DomainInfoCache(default_ttl=10.0)
    info = get_domain_info(
        "example.com", use_cache=True, cache_instance=test_cache
    )

    # 1. Kiểm tra JSON serialization
    serialized = json.dumps(info)
    deserialized = json.loads(serialized)
    assert deserialized["domain"] == "example.com"
    assert deserialized["rdap"]["registrar"] == "Example Registrar"

    # 2. Kiểm tra cache hit lần 2
    cached_info = get_domain_info(
        "example.com", use_cache=True, cache_instance=test_cache
    )
    assert cached_info["cached"] is True

    # 3. Kiểm tra các trường tương thích ngược (security/features.py)
    assert info["a_records"] == ["1.1.1.1"]
    assert info["ns_records"] == ["ns.example.com"]
    assert info["domain_age_days"] == 1500
    assert info["registrar"] == "Example Registrar"
    assert info["asn"] == 13335
    assert info["ca_name"] == "DigiCert"


# -----------------------------------------------------------------------------
# 6. TEST ADAPTER HỢP ĐỒNG API (contracts/api-contract.json)
# -----------------------------------------------------------------------------
def test_to_api_contract_format():
    sample_domain_info = {
        "domain": "test-bank.com",
        "dns": {
            "a": ["198.51.100.1"],
            "aaaa": ["2001:db8::1"],
            "ns": ["ns1.test-bank.com"],
            "ttl": 3600,
        },
        "rdap": {
            "registrar": "Trust Registrar Inc",
            "created_at": "2024-05-01T12:00:00Z",
            "domain_age_days": 170,
        },
        "whois_supplementary": None,
        "network": {
            "asn": 12345,
            "as_org": "BANK-NET",
            "country": "VN",
        },
        "tls": {
            "issuer": "GlobalSign",
            "not_before": "2024-05-02T00:00:00Z",
            "cert_age_days": 169,
        },
    }

    contract_data = to_api_contract_format(sample_domain_info)

    # Khớp chính xác với trường 'infrastructure' trong api-contract.json
    assert contract_data["domain"] == "test-bank.com"
    assert contract_data["dns"]["a"] == ["198.51.100.1"]
    assert contract_data["dns"]["ns"] == ["ns1.test-bank.com"]
    assert contract_data["dns"]["ttl"] == 3600
    assert contract_data["whois"]["registrar"] == "Trust Registrar Inc"
    assert contract_data["whois"]["created_at"] == "2024-05-01T12:00:00Z"
    assert contract_data["whois"]["domain_age_days"] == 170
    assert contract_data["network"]["asn"] == 12345
    assert contract_data["network"]["country"] == "VN"
    assert contract_data["tls"]["issuer"] == "GlobalSign"


def test_cached_infrastructure_provider():
    cache = DomainInfoCache(default_ttl=10.0)
    provider = CachedInfrastructureProvider(cache=cache)

    # Chưa có trong cache -> trả về None
    assert provider.lookup_cached(domain="uncached.com") is None

    # Đưa vào cache
    raw_info = {
        "domain": "cached.com",
        "dns": {"a": ["1.2.3.4"], "ns": ["ns.cached.com"], "ttl": 300},
        "rdap": {"registrar": "Reg Corp", "created_at": None, "domain_age_days": 50},
        "network": {"asn": 999, "as_org": "ORG", "country": "US"},
        "tls": {"issuer": "CA", "not_before": None, "cert_age_days": 10},
    }
    cache.set("cached.com", raw_info)

    result = provider.lookup_cached(domain="cached.com")
    assert result is not None
    assert result["domain"] == "cached.com"
    assert result["whois"]["registrar"] == "Reg Corp"
    assert result["dns"]["a"] == ["1.2.3.4"]


# -----------------------------------------------------------------------------
# 7. TEST TƯƠNG THÍCH NGƯỢC VỚI BÍ DANH lookup()
# -----------------------------------------------------------------------------
def test_backward_compatibility_alias():
    assert lookup is get_domain_info


# -----------------------------------------------------------------------------
# 8. TEST PHÒNG CHỐNG SSRF CHUYỂN HƯỚNG VÀ DOS TRONG RDAP
# -----------------------------------------------------------------------------
def test_is_safe_redirect_target_comprehensive():
    # 1. Từ chối URL rỗng hoặc sai cú pháp
    safe, reason = is_safe_redirect_target("")
    assert safe is False
    assert reason == "SSRF_REDIRECT_EMPTY_URL"

    # 2. Bắt buộc HTTPS (chống downgrade sang HTTP hoặc các scheme khác)
    safe, reason = is_safe_redirect_target("http://rdap.arin.net/registry")
    assert safe is False
    assert reason == "SSRF_REDIRECT_INSECURE_SCHEME"

    safe, reason = is_safe_redirect_target("ftp://rdap.arin.net/file")
    assert safe is False
    assert reason == "SSRF_REDIRECT_INSECURE_SCHEME"

    # 3. Chặn localhost & loopback
    safe, reason = is_safe_redirect_target("https://localhost:8443/domain/test")
    assert safe is False
    assert "LOCALHOST_BLOCKED" in (reason or "")

    safe, reason = is_safe_redirect_target("https://127.0.0.1:8443/domain/test")
    assert safe is False
    assert "IP_LOOPBACK_BLOCKED" in (reason or "")

    # 4. Chặn IP nội bộ (RFC 1918)
    safe, reason = is_safe_redirect_target("https://192.168.1.1/rdap")
    assert safe is False
    assert "IP_PRIVATE_BLOCKED" in (reason or "")

    safe, reason = is_safe_redirect_target("https://10.0.0.1/rdap")
    assert safe is False
    assert "IP_PRIVATE_BLOCKED" in (reason or "")

    # 5. Chặn Link-local (Cloud metadata 169.254.169.254)
    safe, reason = is_safe_redirect_target("https://169.254.169.254/latest/meta-data")
    assert safe is False
    assert "IP_LINK_LOCAL_BLOCKED" in (reason or "")

    # 6. Chống DNS Rebinding: Hostname công khai nhưng DNS trỏ về IP nội bộ
    with patch("socket.getaddrinfo") as mock_getaddrinfo:
        # Giả lập tên miền phân giải về 127.0.0.1
        mock_getaddrinfo.return_value = [
            (2, 1, 6, "", ("127.0.0.1", 443))
        ]
        safe, reason = is_safe_redirect_target("https://attacker-rebind.com/domain/test")
        assert safe is False
        assert "SSRF_REDIRECT_PRIVATE_IP_BLOCKED_127.0.0.1" in (reason or "")


@patch("security.domain_info.is_safe_redirect_target")
@patch("httpx.Client.stream")
def test_safe_fetch_rdap_redirect_insecure_scheme(mock_http_stream, mock_is_safe):
    # Lần 1: request ban đầu an toàn, server trả về 302 sang http://
    mock_resp_302 = MagicMock()
    mock_resp_302.status_code = 302
    mock_resp_302.headers = {"Location": "http://insecure-hop.example.com/domain/test"}

    mock_http_stream.return_value.__enter__.return_value = mock_resp_302
    # is_safe_redirect_target cho lần 1 qua (bootstrap https), lần 2 từ chối vì http://
    mock_is_safe.side_effect = [(True, None), (False, "SSRF_REDIRECT_INSECURE_SCHEME")]

    status, data, err = safe_fetch_rdap("test.com", timeout=2.0)
    assert status == 400
    assert data is None
    assert err == "SSRF_REDIRECT_INSECURE_SCHEME"


@patch("security.domain_info.is_safe_redirect_target")
@patch("httpx.Client.stream")
def test_safe_fetch_rdap_redirect_private_ip(mock_http_stream, mock_is_safe):
    mock_resp_302 = MagicMock()
    mock_resp_302.status_code = 302
    mock_resp_302.headers = {"Location": "https://192.168.1.100/rdap"}

    mock_http_stream.return_value.__enter__.return_value = mock_resp_302
    mock_is_safe.side_effect = [(True, None), (False, "SSRF_REDIRECT_BLOCKED_IP_PRIVATE_BLOCKED")]

    status, data, err = safe_fetch_rdap("test.com", timeout=2.0)
    assert status == 400
    assert data is None
    assert err == "SSRF_REDIRECT_BLOCKED_IP_PRIVATE_BLOCKED"


@patch("security.domain_info.is_safe_redirect_target", return_value=(True, None))
@patch("httpx.Client.stream")
def test_safe_fetch_rdap_redirect_too_many(mock_http_stream, mock_is_safe):
    # Giả lập redirect loop vô tận > 3 lần
    mock_resp_302 = MagicMock()
    mock_resp_302.status_code = 302
    mock_resp_302.headers = {"Location": "https://hop.rdap.org/domain/test"}

    mock_http_stream.return_value.__enter__.return_value = mock_resp_302

    status, data, err = safe_fetch_rdap("test.com", timeout=2.0)
    assert status == 400
    assert data is None
    assert err == "RDAP_TOO_MANY_REDIRECTS"


@patch("security.domain_info.is_safe_redirect_target", return_value=(True, None))
@patch("httpx.Client.stream")
def test_safe_fetch_rdap_response_too_large_content_length(mock_http_stream, mock_is_safe):
    # Server khai báo Content-Length vượt quá 512 KB
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"Content-Length": "600000"}  # 600 KB > 512 KB

    mock_http_stream.return_value.__enter__.return_value = mock_resp

    status, data, err = safe_fetch_rdap("test.com", timeout=2.0)
    assert status == 413
    assert data is None
    assert err == "RDAP_RESPONSE_TOO_LARGE"


@patch("security.domain_info.is_safe_redirect_target", return_value=(True, None))
@patch("httpx.Client.stream")
def test_safe_fetch_rdap_response_too_large_body_bytes(mock_http_stream, mock_is_safe):
    # Server không có Content-Length nhưng gửi body vượt quá 512 KB
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {}
    mock_resp.iter_raw.return_value = [b"X" * 300_000, b"Y" * 300_000]

    mock_http_stream.return_value.__enter__.return_value = mock_resp

    status, data, err = safe_fetch_rdap("test.com", timeout=2.0)
    assert status == 413
    assert data is None
    assert err == "RDAP_RESPONSE_TOO_LARGE"


@patch("security.domain_info.is_safe_redirect_target", return_value=(True, None))
@patch("httpx.Client.stream")
def test_safe_fetch_rdap_stops_stream_before_extra_chunk(mock_stream, mock_is_safe):
    # Third chunk must never be requested once the byte limit is exceeded.
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {}
    seen = []
    def chunks(*args, **kwargs):
        for length in (300_000, 300_000, 10):
            seen.append(length)
            yield b"A" * length
    mock_resp.iter_raw.side_effect = chunks
    mock_stream.return_value.__enter__.return_value = mock_resp
    status, data, error = safe_fetch_rdap("example.com")
    assert (status, data, error) == (413, None, "RDAP_RESPONSE_TOO_LARGE")
    assert seen == [300_000, 300_000]


# -----------------------------------------------------------------------------
# 9. TEST XÁC THỰC JSONSCHEMA DRAFT 2020-12 THEO HỢP ĐỒNG API
# -----------------------------------------------------------------------------
def test_to_api_contract_format_jsonschema_validation():
    contract_path = Path("contracts/api-contract.json")
    assert contract_path.exists(), "Không tìm thấy contracts/api-contract.json"

    with open(contract_path, encoding="utf-8") as f:
        contract_data = json.load(f)

    infra_schema = contract_data["schemas"]["AnalyzeResponse"]["properties"]["infrastructure"]
    validator = jsonschema.Draft202012Validator(infra_schema)

    # 1. Trường hợp dữ liệu đầy đủ (live)
    full_sample = {
        "domain": "test-bank.com.vn",
        "dns": {
            "a": ["203.162.0.11"],
            "aaaa": ["2405:4800:100::1"],
            "ns": ["ns1.test-bank.com.vn"],
            "ttl": 300,
        },
        "rdap": {
            "registrar": "VNNIC Registrar",
            "created_at": "2020-01-15T08:00:00Z",
            "domain_age_days": 1800,
        },
        "network": {
            "asn": 7552,
            "as_org": "VIETEL-AS",
            "country": "VN",
        },
        "tls": {
            "issuer": "DigiCert Global Root CA",
            "not_before": "2024-01-01T00:00:00Z",
            "cert_age_days": 120,
        },
    }
    contract_full = to_api_contract_format(full_sample, source="live")
    validator.validate(contract_full)  # Không quăng ngoại lệ

    # 2. Trường hợp cache hit
    contract_cached = to_api_contract_format(full_sample, source="cache")
    validator.validate(contract_cached)
    assert contract_cached["source"] == "cache"

    # 3. Trường hợp thất bại / không khả dụng (unavailable)
    contract_unavail = to_api_contract_format(None, source="unavailable")
    validator.validate(contract_unavail)
    assert contract_unavail == {"source": "unavailable"}

    # 4. Kiểm tra toàn bộ 10 mẫu thực tế trong domain_info_samples.json
    samples_path = Path("security/output/domain_info_samples.json")
    if samples_path.exists():
        with open(samples_path, encoding="utf-8") as f:
            samples = json.load(f)
        for item in samples:
            formatted = to_api_contract_format(item, source="live")
            validator.validate(formatted)

    # 5. Kiểm tra tính nghiêm ngặt: additionalProperties=false
    invalid_sample = dict(contract_full)
    invalid_sample["unknown_field_attack"] = "malicious"
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(invalid_sample)

