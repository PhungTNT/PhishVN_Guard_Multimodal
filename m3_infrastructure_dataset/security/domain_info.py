"""Module M3: Tra cứu hạ tầng mạng và đăng ký tên miền (DNS & RDAP)
Phụ trách: THÙY LINH (TV3 - Security & Infrastructure)
Đồ án: PhishVN Guard - CSR301 Group 2

Chức năng chính:
1. Phân giải DNS A, NS, MX, AAAA bằng dnspython kèm TTL và xử lý lỗi (NXDOMAIN, NoAnswer, Timeout).
2. Tra cứu RDAP (Registration Data Access Protocol) chuẩn RFC 7483/9083:
   - Nhà đăng ký (registrar), ngày tạo (created_at), ngày hết hạn (expires_at), tuổi domain (domain_age_days),
     nameservers, domain status.
   - WHOIS truyền thống chỉ đóng vai trò nguồn bổ sung tùy chọn (supplementary fallback), KHÔNG thay thế RDAP.
3. Bộ nhớ đệm TTL Cache (cấu hình được thời gian sống, mặc định 300s) chống spam truy vấn lặp lại.
4. Cơ chế phòng thủ bảo mật:
   - Phòng chống SSRF (chặn IP private, loopback, link-local, localhost, tên miền bất thường).
   - Timeout độc lập cho từng truy vấn mạng, không làm treo ứng dụng FastAPI.
   - Tuyệt đối không tải nội dung web / URL đầy đủ, chỉ tra cứu hostname.
   - Không ghi log dữ liệu nhạy cảm hoặc token.
5. Adapter chuyển đổi dữ liệu chuẩn khớp với hợp đồng API (contracts/api-contract.json).
6. Tương thích ngược 100% với hàm lookup() cũ cho security/features.py.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

import dns.exception
import dns.resolver
import httpx

# Cố gắng import rdap library nếu có, nếu chưa có sẽ dùng HTTP RDAP Client
try:
    import rdap  # type: ignore
    import rdap.exceptions  # type: ignore
    _RDAP_LIB_AVAILABLE = True
except ImportError:
    rdap = None  # type: ignore
    _RDAP_LIB_AVAILABLE = False

# Import python-whois chỉ dùng làm nguồn bổ sung tùy chọn (optional supplementary fallback)
try:
    import whois  # type: ignore
    _WHOIS_AVAILABLE = True
except ImportError:
    whois = None  # type: ignore
    _WHOIS_AVAILABLE = False

logger = logging.getLogger("phishvn.domain_info")

# Regex kiểm tra cú pháp tên miền theo chuẩn RFC 1035 / 1123
_DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


# -----------------------------------------------------------------------------
# 1. BỘ NHỚ ĐỆM TTL CACHE CẤU HÌNH ĐƯỢC
# -----------------------------------------------------------------------------
class DomainInfoCache:
    """Bộ nhớ đệm trong RAM hỗ trợ TTL (Time-To-Live) cấu hình được."""

    def __init__(self, default_ttl: float = 300.0, max_size: int = 1000):
        self.default_ttl = float(default_ttl)
        self.max_size = int(max_size)
        self._store: dict[str, tuple[float, dict[str, Any]]] = {}

    def get(self, key: str) -> dict[str, Any] | None:
        clean_key = key.strip().lower()
        if clean_key not in self._store:
            return None
        expire_at, value = self._store[clean_key]
        if time.time() > expire_at:
            # Đã hết hạn TTL
            del self._store[clean_key]
            return None
        return value

    def set(self, key: str, value: dict[str, Any], ttl: float | None = None) -> None:
        clean_key = key.strip().lower()
        if len(self._store) >= self.max_size and clean_key not in self._store:
            # Xóa bớt phần tử cũ nhất nếu cache đầy
            oldest_key = min(self._store, key=lambda k: self._store[k][0], default=None)
            if oldest_key:
                del self._store[oldest_key]

        effective_ttl = float(ttl) if ttl is not None else self.default_ttl
        expire_at = time.time() + effective_ttl
        self._store[clean_key] = (expire_at, value)

    def clear(self) -> None:
        self._store.clear()

    def size(self) -> int:
        # Dọn dẹp các bản ghi hết hạn và trả về số lượng còn hiệu lực
        now = time.time()
        expired = [k for k, (exp, _) in self._store.items() if now > exp]
        for k in expired:
            del self._store[k]
        return len(self._store)


# Khởi tạo cache toàn cục (mặc định TTL đọc từ ENV hoặc 300 giây)
_DEFAULT_CACHE_TTL = float(os.getenv("PHISHVN_CACHE_TTL", 300.0))
_GLOBAL_CACHE = DomainInfoCache(default_ttl=_DEFAULT_CACHE_TTL)


# -----------------------------------------------------------------------------
# 2. XỬ LÝ VÀ KIỂM TRA BẢO MẬT TÊN MIỀN (CHỐNG SSRF)
# -----------------------------------------------------------------------------
def extract_hostname(url_or_domain: str) -> str:
    """Trích xuất hostname sạch từ chuỗi đầu vào (hỗ trợ cả URL hoặc tên miền thô)."""
    raw = (url_or_domain or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or raw
    else:
        # Bỏ path, query string và port nếu có
        host = raw.split("/")[0].split("?")[0].split("#")[0].split(":")[0].strip()
    # Loại bỏ dấu chấm cuối cùng (FQDN format e.g. 'google.com.')
    return host.rstrip(".").lower()


def is_ip_or_private(host: str) -> tuple[bool, str | None]:
    """Kiểm tra xem host có phải là IP, localhost, hoặc địa chỉ nội bộ (SSRF risk) không.

    Trả về (is_blocked, reason).
    """
    if not host:
        return True, "EMPTY_HOSTNAME"

    if host in {"localhost", "localhost.localdomain", "broadcasthost", "local"}:
        return True, "LOCALHOST_BLOCKED"

    # Kiểm tra địa chỉ IP
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback:
            return True, "IP_LOOPBACK_BLOCKED"
        if ip.is_link_local:
            return True, "IP_LINK_LOCAL_BLOCKED"
        if ip.is_private:
            return True, "IP_PRIVATE_BLOCKED"
        if ip.is_multicast:
            return True, "IP_MULTICAST_BLOCKED"
        if ip.is_reserved:
            return True, "IP_RESERVED_BLOCKED"
        # Địa chỉ IP công cộng: không chặn nhưng ghi nhận là IP chứ không phải FQDN
        return False, "IS_PUBLIC_IP"
    except ValueError:
        pass

    return False, None


def validate_domain_name(domain: str) -> tuple[bool, str | None]:
    """Kiểm tra cú pháp tên miền có hợp lệ trước khi gửi truy vấn ra ngoài mạng."""
    is_blocked, reason = is_ip_or_private(domain)
    if is_blocked:
        return False, reason

    if len(domain) > 253:
        return False, "DOMAIN_TOO_LONG"

    if not _DOMAIN_REGEX.match(domain):
        return False, "INVALID_DOMAIN_SYNTAX"

    return True, None


# Cấu hình bảo mật RDAP chống SSRF & DoS
DEFAULT_RDAP_BOOTSTRAP = "https://rdap.org/domain/"
MAX_RDAP_REDIRECTS = 3
MAX_RDAP_RESPONSE_BYTES = 524_288  # 512 KB


def is_safe_redirect_target(url: str) -> tuple[bool, str | None]:
    """Kiểm tra URL đích chuyển hướng có an toàn không (chống SSRF).

    Quy tắc an ninh:
    - Bắt buộc giao thức HTTPS (chống downgrade).
    - Hostname không được rỗng hoặc là localhost/IP nội bộ.
    - Phân giải DNS của hostname đích không được trỏ về IP private/loopback/link-local (chống DNS Rebinding).
    """
    if not url:
        return False, "SSRF_REDIRECT_EMPTY_URL"

    try:
        parsed = urlparse(url)
    except Exception:
        return False, "SSRF_REDIRECT_INVALID_URL"

    if parsed.scheme.lower() != "https":
        return False, "SSRF_REDIRECT_INSECURE_SCHEME"

    host = parsed.hostname
    if not host:
        return False, "SSRF_REDIRECT_EMPTY_HOST"

    host = host.lower().strip()
    is_blocked, reason = is_ip_or_private(host)
    if is_blocked:
        return False, f"SSRF_REDIRECT_BLOCKED_{reason}"

    # Kiểm tra phân giải IP của hostname đích (DNS Rebinding Defense)
    try:
        addr_info = socket.getaddrinfo(host, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for _, _, _, _, sockaddr in addr_info:
            ip_str = sockaddr[0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if (
                    ip_obj.is_loopback
                    or ip_obj.is_private
                    or ip_obj.is_link_local
                    or ip_obj.is_multicast
                    or ip_obj.is_reserved
                ):
                    return False, f"SSRF_REDIRECT_PRIVATE_IP_BLOCKED_{ip_str}"
            except ValueError:
                pass
    except socket.gaierror as exc:
        return False, f"SSRF_REDIRECT_DNS_FAIL_{type(exc).__name__}"
    except Exception as exc:
        return False, f"SSRF_REDIRECT_DNS_CHECK_ERROR_{type(exc).__name__}"

    return True, None


# -----------------------------------------------------------------------------
# 3. TRUY VẤN DNS (A, NS, MX, AAAA, TTL) DÙNG DNSPYTHON
# -----------------------------------------------------------------------------
def query_dns(domain: str, timeout: float = 2.5) -> dict[str, Any]:
    """Query A/AAAA/NS/MX separately without discarding partial successes.

    `record_status` is essential: an empty NS list following a timeout is
    *unknown*, not proof that a hostname has no NS records. The ordinary
    `status` remains backward compatible for successful/NXDOMAIN results.
    """
    result: dict[str, Any] = {
        "a": [], "aaaa": [], "ns": [], "mx": [], "ttl": None,
        "status": "success", "error": None, "record_status": {},
        "record_errors": {},
    }
    is_valid, reason = validate_domain_name(domain)
    if not is_valid and reason != "IS_PUBLIC_IP":
        result.update(status="skipped", error=reason)
        return result

    resolver = dns.resolver.Resolver()
    resolver.lifetime = max(1.0, float(timeout))
    resolver.timeout = max(1.0, float(timeout))
    has_answer = False
    for rtype, key in (("A", "a"), ("AAAA", "aaaa"), ("NS", "ns"), ("MX", "mx")):
        try:
            answers = resolver.resolve(domain, rtype, lifetime=timeout)
            result["record_status"][rtype] = "success" if answers else "no_answer"
            if answers:
                has_answer = True
                if result["ttl"] is None and getattr(answers, "rrset", None) is not None:
                    result["ttl"] = answers.rrset.ttl
                if rtype == "MX":
                    ordered = sorted(answers, key=lambda x: getattr(x, "preference", 0))
                    result[key] = [str(r.exchange).rstrip(".").lower() for r in ordered]
                else:
                    result[key] = sorted({str(r).rstrip(".").lower() for r in answers})
        except dns.resolver.NXDOMAIN:
            result["record_status"][rtype] = "nxdomain"
        except dns.resolver.NoAnswer:
            result["record_status"][rtype] = "no_answer"
        except dns.resolver.Timeout:
            result["record_status"][rtype] = "timeout"
            result["record_errors"][rtype] = f"DNS_TIMEOUT_ON_{rtype}"
        except dns.exception.DNSException as exc:
            result["record_status"][rtype] = "error"
            result["record_errors"][rtype] = f"DNS_{type(exc).__name__}_ON_{rtype}"
        except Exception as exc:
            result["record_status"][rtype] = "error"
            result["record_errors"][rtype] = f"DNS_UNEXPECTED_{type(exc).__name__}_ON_{rtype}"
    states = set(result["record_status"].values())
    if has_answer:
        # Preserve validated A/NS/MX answers even if AAAA or another record
        # type times out. Prior code returned timeout and the exporter erased
        # all useful DNS evidence.
        result["status"] = "partial" if ("timeout" in states or "error" in states) else "success"
    elif "nxdomain" in states:
        result["status"] = "nxdomain"
        result["error"] = "DOMAIN_NOT_FOUND_NXDOMAIN"
    elif "timeout" in states or "error" in states:
        result["status"] = "timeout" if "timeout" in states else "error"
    else:
        result["status"] = "no_answer"
        result["error"] = "NO_DNS_RECORDS_FOUND"
    if result["record_errors"]:
        result["error"] = ";".join(result["record_errors"].values())
    return result


# -----------------------------------------------------------------------------
# 4. TRUY VẤN RDAP (REGISTRATION DATA ACCESS PROTOCOL) CHUẨN RFC 7483/9083
# -----------------------------------------------------------------------------
def _parse_rdap_json(data: dict[str, Any], query_domain: str) -> dict[str, Any]:
    """Phân tích dữ liệu JSON trả về từ RDAP server theo chuẩn RFC 7483."""
    domain_name = data.get("ldhName") or data.get("handle") or query_domain
    if isinstance(domain_name, str):
        domain_name = domain_name.lower().rstrip(".")

    # 1. Trích xuất nhà đăng ký (Registrar)
    registrar: str | None = None
    entities = data.get("entities") or []
    for ent in entities:
        roles = ent.get("roles") or []
        if "registrar" in roles:
            # Thử lấy từ vcardArray
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                for prop in vcard[1]:
                    if isinstance(prop, list) and len(prop) > 3 and prop[0] == "fn":
                        registrar = str(prop[3])
                        break
            if not registrar:
                registrar = ent.get("handle") or ent.get("name")
            if registrar:
                break

    # 2. Trích xuất các mốc thời gian từ events
    created_at: str | None = None
    expires_at: str | None = None
    updated_at: str | None = None

    events = data.get("events") or []
    for ev in events:
        action = ev.get("eventAction")
        date_str = ev.get("eventDate")
        if not date_str:
            continue
        if action == "registration":
            created_at = str(date_str)
        elif action == "expiration":
            expires_at = str(date_str)
        elif action in {"last changed", "last update of RDAP database"}:
            if updated_at is None:
                updated_at = str(date_str)

    # 3. Tính tuổi tên miền (domain_age_days)
    domain_age_days: int | None = None
    if created_at:
        try:
            # Hỗ trợ ISO format có Z hoặc offset
            clean_date = created_at.replace("Z", "+00:00")
            dt = datetime.fromisoformat(clean_date)
            now = datetime.now(timezone.utc)
            delta_days = (now - dt).days
            domain_age_days = max(0, delta_days)
        except Exception:
            domain_age_days = None

    # 4. Trích xuất nameservers
    nameservers: list[str] = []
    ns_list = data.get("nameservers") or []
    for ns in ns_list:
        ldh = ns.get("ldhName") or ns.get("unicodeName")
        if ldh and isinstance(ldh, str):
            nameservers.append(ldh.lower().rstrip("."))
    nameservers = sorted(list(set(nameservers)))

    # 5. Trích xuất domain status
    status_list = data.get("status") or []
    if isinstance(status_list, list):
        status = [str(s).lower() for s in status_list]
    else:
        status = []

    return {
        "status": "success",
        "domain": domain_name,
        "registrar": registrar,
        "created_at": created_at,
        "expires_at": expires_at,
        "updated_at": updated_at,
        "domain_age_days": domain_age_days,
        "nameservers": nameservers,
        "domain_status": status,
        "error": None,
    }


def safe_fetch_rdap(domain: str, timeout: float = 3.0) -> tuple[int, dict[str, Any] | None, str | None]:
    """Bounded RDAP transfer; never buffer response body before size checks.

    RDAP bootstrap endpoint is fixed; redirects validated before follow-up.
    Uses `Client.send(..., stream=True)` and closes each response deterministically.
    A preflight DNS check is defense in depth, not a proof against DNS rebinding
    between resolution and socket connect: network egress ACL is still required.
    """
    valid, reason = validate_domain_name(domain)
    if not valid:
        return 400, None, reason
    current_url = f"{DEFAULT_RDAP_BOOTSTRAP}{domain}"
    headers = {"Accept": "application/rdap+json, application/json",
               "User-Agent": "PhishVN-Guard-M3-RDAP/1.1"}
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
            for hop in range(MAX_RDAP_REDIRECTS + 1):
                safe, reason = is_safe_redirect_target(current_url)
                if not safe:
                    return 400, None, reason
                try:
                    request = client.build_request("GET", current_url, headers=headers)
                    resp = client.send(request, stream=True)
                except httpx.TimeoutException:
                    return 408, None, "RDAP_QUERY_TIMEOUT"
                except httpx.RequestError as exc:
                    return 500, None, f"RDAP_NETWORK_ERROR_{type(exc).__name__}"
                try:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        if hop >= MAX_RDAP_REDIRECTS:
                            return 400, None, "RDAP_TOO_MANY_REDIRECTS"
                        location = resp.headers.get("Location")
                        if not location:
                            return 400, None, "RDAP_INVALID_REDIRECT_NO_LOCATION"
                        current_url = urljoin(current_url, location)
                        continue
                    length = resp.headers.get("Content-Length")
                    if isinstance(length, str) and length.isdigit() and int(length) > MAX_RDAP_RESPONSE_BYTES:
                        return 413, None, "RDAP_RESPONSE_TOO_LARGE"
                    if resp.status_code != 200:
                        if resp.status_code == 404:
                            return 404, None, "RDAP_404_NOT_FOUND"
                        if resp.status_code == 429:
                            return 429, None, "RDAP_429_RATE_LIMITED"
                        return resp.status_code, None, f"RDAP_HTTP_{resp.status_code}"
                    body = bytearray()
                    for chunk in resp.iter_bytes(chunk_size=16384):
                        if len(body) + len(chunk) > MAX_RDAP_RESPONSE_BYTES:
                            return 413, None, "RDAP_RESPONSE_TOO_LARGE"
                        body.extend(chunk)
                    try:
                        data = json.loads(body)
                    except (ValueError, UnicodeDecodeError):
                        return 500, None, "RDAP_INVALID_JSON_RESPONSE"
                    if not isinstance(data, dict):
                        return 500, None, "RDAP_INVALID_JSON_TYPE"
                    return 200, data, None
                finally:
                    resp.close()
    except Exception as exc:
        return 500, None, f"RDAP_CLIENT_ERROR_{type(exc).__name__}"
    return 400, None, "RDAP_TOO_MANY_REDIRECTS"


def query_rdap(domain: str, timeout: float = 3.0) -> dict[str, Any]:
    """Thực hiện truy vấn RDAP thật từ bootstrap service uy tín (rdap.org / IANA).

    Bảo mật:
    - Chỉ cho phép HTTPS, timeout chặt chẽ.
    - Kiểm soát và xác thực từng redirect, giới hạn 3 lần chuyển hướng.
    - Chặn SSRF trước khi kết nối (chặn localhost, private IP, link-local).
    - Giới hạn kích thước phản hồi tối đa 512 KB.
    - Trả về cấu trúc ổn định, không bao giờ làm sập chương trình.
    """
    empty_result: dict[str, Any] = {
        "status": "error",
        "domain": domain,
        "registrar": None,
        "created_at": None,
        "expires_at": None,
        "updated_at": None,
        "domain_age_days": None,
        "nameservers": [],
        "domain_status": [],
        "error": None,
    }

    is_valid, reason = validate_domain_name(domain)
    if not is_valid:
        empty_result["status"] = "skipped"
        empty_result["error"] = reason
        return empty_result

    status_code, raw_json, error_msg = safe_fetch_rdap(domain, timeout=timeout)
    if status_code == 200 and raw_json:
        return _parse_rdap_json(raw_json, domain)
    elif status_code == 404:
        empty_result["status"] = "not_found"
        empty_result["error"] = error_msg or "RDAP_404_NOT_FOUND"
        return empty_result
    elif status_code == 429:
        empty_result["status"] = "rate_limited"
        empty_result["error"] = error_msg or "RDAP_429_RATE_LIMITED"
        return empty_result
    elif status_code == 408 or "TIMEOUT" in (error_msg or ""):
        empty_result["status"] = "timeout"
        empty_result["error"] = error_msg or "RDAP_QUERY_TIMEOUT"
        return empty_result
    else:
        empty_result["status"] = "error"
        empty_result["error"] = error_msg or f"RDAP_ERROR_{status_code}"
        return empty_result


# -----------------------------------------------------------------------------
# 5. NGUỒN BỔ SUNG TÙY CHỌN: WHOIS TRUYỀN THỐNG (OPTIONAL SUPPLEMENTARY FALLBACK)
# -----------------------------------------------------------------------------
def query_whois_supplementary(domain: str) -> dict[str, Any]:
    """Truy vấn WHOIS truyền thống (chỉ là nguồn bổ sung tùy chọn, KHÔNG thay thế RDAP)."""
    result: dict[str, Any] = {
        "is_available": False,
        "registrar": None,
        "creation_date": None,
        "domain_age_days": None,
        "error": None,
    }

    if not _WHOIS_AVAILABLE or whois is None:
        result["error"] = "PYTHON_WHOIS_NOT_INSTALLED"
        return result

    is_valid, reason = validate_domain_name(domain)
    if not is_valid:
        result["error"] = reason
        return result

    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list) and creation_date:
            creation_date = creation_date[0]

        creation_str = None
        domain_age_days = None

        if isinstance(creation_date, datetime):
            if creation_date.tzinfo is None:
                creation_date = creation_date.replace(tzinfo=timezone.utc)
            creation_str = creation_date.isoformat()
            now = datetime.now(timezone.utc)
            domain_age_days = max(0, (now - creation_date).days)

        registrar = w.registrar
        if isinstance(registrar, list) and registrar:
            registrar = registrar[0]

        result["is_available"] = True
        result["registrar"] = str(registrar) if registrar else None
        result["creation_date"] = creation_str
        result["domain_age_days"] = domain_age_days
        return result
    except Exception as exc:
        result["error"] = f"WHOIS_{type(exc).__name__}"
        return result


# -----------------------------------------------------------------------------
# 6. THÔNG TIN HẠ TẦNG PHỤ TRỢ: ASN & CHỨNG CHỈ TLS/SSL
# -----------------------------------------------------------------------------
def query_asn(ip: str, timeout: float = 2.0) -> dict[str, Any]:
    """Compatibility API, now backed by encrypted RIPEstat metadata.

    Legacy ip-api over plaintext HTTP was removed because it could be modified
    in transit. Country is unknown unless a trusted provider supplies it.
    """
    from security.live_enrichment_v2 import query_asn_https
    return query_asn_https(ip, timeout=timeout)


def query_tls_cert(hostname: str, port: int = 443, timeout: float = 2.5) -> dict[str, Any]:
    """Compatibility TLS API: DNS preflight plus pinned IP, verified SNI cert.

    No HTTP page is fetched. For collectors with a recent DNS result, prefer
    live_enrichment_v2.query_tls_pinned(host, checked_ip) directly.
    """
    from security.live_enrichment_v2 import public_ip, query_tls_pinned
    good, reason = validate_domain_name(hostname)
    if not good:
        return {"status": "skipped", "error": reason, "issuer": None,
                "not_before": None, "cert_age_days": None}
    # Query DNS for this hostname now. Handshake pins a vetted global IP;
    # hostname will never be resolved again at socket connect time.
    dns_answer = query_dns(hostname, timeout=timeout)
    ips = [str(ip) for ip in dns_answer.get("a", []) if public_ip(str(ip))]
    if not ips:
        return {"status": "skipped", "error": "NO_GLOBAL_PUBLIC_IPV4",
                "issuer": None, "not_before": None, "cert_age_days": None}
    return query_tls_pinned(hostname, ips[0], timeout=timeout, port=port)


# -----------------------------------------------------------------------------
# 7. HÀM TỔNG HỢP CHÍNH: get_domain_info (KÈM BÍ DANH lookup)
# -----------------------------------------------------------------------------
def get_domain_info(
    domain_or_url: str,
    timeout: float = 3.0,
    use_cache: bool = True,
    include_whois_fallback: bool = False,
    cache_instance: DomainInfoCache | None = None,
) -> dict[str, Any]:
    """Tra cứu toàn diện hạ tầng của tên miền (DNS + RDAP + ASN + TLS).

    Args:
        domain_or_url: Tên miền hoặc URL cần tra cứu.
        timeout: Thời gian chờ tối đa cho các truy vấn mạng (giây).
        use_cache: Bật/tắt bộ nhớ đệm TTL cache.
        include_whois_fallback: Bật tra cứu WHOIS truyền thống làm nguồn phụ.
        cache_instance: Bộ nhớ đệm tùy chọn (nếu None sẽ dùng _GLOBAL_CACHE).

    Returns:
        Dictionary JSON-serializable chứa kết quả chi tiết, chuẩn hóa và an toàn.
    """
    domain = extract_hostname(domain_or_url)
    cache = cache_instance or _GLOBAL_CACHE

    if use_cache:
        cached_result = cache.get(domain)
        if cached_result is not None:
            # Tạo bản sao và đánh dấu cached=True
            res = json.loads(json.dumps(cached_result))
            res["cached"] = True
            return res

    now_utc = datetime.now(timezone.utc).isoformat()
    is_valid_domain, block_reason = validate_domain_name(domain)

    # 1. Tra cứu DNS
    dns_data = query_dns(domain, timeout=timeout)

    # 2. RDAP belongs to the registrable domain, not a host subdomain.
    # Import lazily to avoid a circular module import during startup.
    from security.live_enrichment_v2 import registration_domain
    reg_domain, reg_method = registration_domain(domain)
    rdap_data = query_rdap(reg_domain, timeout=timeout) if reg_domain else {
        "status": "skipped", "error": "NO_REGISTRABLE_DOMAIN",
        "registrar": None, "domain_age_days": None}
    rdap_data["queried_registration_domain"] = reg_domain
    rdap_data["registration_domain_method"] = reg_method
    if rdap_data.get("status") == "not_found":
        rdap_data["interpretation"] = "RDAP_404_NOT_PROOF_DOMAIN_UNREGISTERED"

    # 3. WHOIS (traditional) is opt-in only; avoid unrequested traffic.
    whois_data: dict[str, Any] | None = None
    if include_whois_fallback and reg_domain and rdap_data.get("status") != "success":
        whois_data = query_whois_supplementary(reg_domain)

    # 4. Tra cứu ASN từ địa chỉ IP đầu tiên trong DNS A record
    first_ip = dns_data["a"][0] if dns_data["a"] else None
    asn_data = query_asn(first_ip, timeout=min(2.0, timeout)) if first_ip else {
        "asn": None,
        "as_org": None,
        "country": None,
        "status": "skipped",
        "error": "NO_IP_AVAILABLE",
    }

    # 5. Tra cứu TLS Issuer
    tls_data = query_tls_cert(domain, timeout=min(2.5, timeout))

    # Ưu tiên dữ liệu đăng ký từ RDAP, fallback sang WHOIS nếu có
    effective_registrar = rdap_data.get("registrar")
    effective_age_days = rdap_data.get("domain_age_days")
    if effective_registrar is None and whois_data and whois_data.get("registrar"):
        effective_registrar = whois_data["registrar"]
    if effective_age_days is None and whois_data and whois_data.get("domain_age_days") is not None:
        effective_age_days = whois_data["domain_age_days"]

    full_result: dict[str, Any] = {
        "domain": domain,
        "queried_at": now_utc,
        "cached": False,
        "is_safe_target": is_valid_domain,
        "block_reason": block_reason,
        "dns": dns_data,
        "rdap": rdap_data,
        "whois_supplementary": whois_data,
        "network": asn_data,
        "tls": tls_data,
        # Các trường top-level tương thích ngược 100% với callers cũ (như security/features.py)
        "a_records": dns_data["a"],
        "ns_records": dns_data["ns"],
        "mx_records": dns_data["mx"],
        "domain_age_days": effective_age_days,
        "registrar": effective_registrar,
        "asn": asn_data.get("asn"),
        "ca_name": tls_data.get("issuer"),
    }

    if use_cache and is_valid_domain:
        cache.set(domain, full_result)

    return full_result


# Bí danh tương thích ngược tuyệt đối với code hiện tại
lookup = get_domain_info
dns_lookup = get_domain_info


# -----------------------------------------------------------------------------
# 8. ADAPTER TƯƠNG THÍCH HỢP ĐỒNG API (contracts/api-contract.json)
# -----------------------------------------------------------------------------
def to_api_contract_format(data: dict[str, Any] | None, source: str = "cache") -> dict[str, Any]:
    """Chuyển đổi kết quả domain_info thành đúng cấu trúc trường `infrastructure` chuẩn của contracts/api-contract.json.

    Đặc tả schema `infrastructure`:
    - additionalProperties: false (tuyệt đối không chứa trường lạ ngoài schema)
    - domain: string
    - dns: object | null (a: array of ipv4, aaaa: array of ipv6, ns: array of string, ttl: integer | null)
    - whois: object | null (registrar: string | null, created_at: string date-time | null, domain_age_days: integer >= 0 | null)
    - network: object | null (asn: integer | null, as_org: string | null, country: string regex ^[A-Z]{2}$ | null)
    - tls: object | null (issuer: string | null, not_before: string date-time | null, cert_age_days: integer >= 0 | null)
    - source: 'live' | 'cache' | 'unavailable'
    """
    if (
        not data
        or source == "unavailable"
        or data.get("source") == "unavailable"
        or data.get("is_safe_target") is False
    ):
        return {
            "source": "unavailable"
        }

    dns_section = data.get("dns") or {}
    rdap_section = data.get("rdap") or {}
    whois_sec = data.get("whois_supplementary") or {}
    network_section = data.get("network") or {}
    tls_section = data.get("tls") or {}

    reg = rdap_section.get("registrar") or whois_sec.get("registrar")
    created = rdap_section.get("created_at") or whois_sec.get("creation_date")
    age_days = rdap_section.get("domain_age_days")
    if age_days is None:
        age_days = whois_sec.get("domain_age_days")

    # Chuẩn hóa created_at thành định dạng ISO 8601 hợp lệ hoặc null
    clean_created = None
    if created and isinstance(created, str):
        try:
            clean_date = created.replace("Z", "+00:00")
            dt = datetime.fromisoformat(clean_date)
            clean_created = dt.isoformat().replace("+00:00", "Z")
        except Exception:
            clean_created = None

    # Chuẩn hóa not_before thành định dạng ISO 8601 hợp lệ hoặc null
    clean_not_before = None
    raw_not_before = tls_section.get("not_before")
    if raw_not_before and isinstance(raw_not_before, str):
        try:
            clean_date = raw_not_before.replace("Z", "+00:00")
            dt = datetime.fromisoformat(clean_date)
            clean_not_before = dt.isoformat().replace("+00:00", "Z")
        except Exception:
            clean_not_before = None

    # Chuẩn hóa country code theo regex ^[A-Z]{2}$
    country = network_section.get("country")
    if not (country and isinstance(country, str) and re.match(r"^[A-Z]{2}$", country)):
        country = None

    # Lọc danh sách IPv4
    valid_ipv4: list[str] = []
    for ip_str in dns_section.get("a", []):
        if isinstance(ip_str, str):
            try:
                if ipaddress.ip_address(ip_str).version == 4:
                    valid_ipv4.append(ip_str)
            except ValueError:
                pass

    # Lọc danh sách IPv6
    valid_ipv6: list[str] = []
    for ip_str in dns_section.get("aaaa", []):
        if isinstance(ip_str, str):
            try:
                if ipaddress.ip_address(ip_str).version == 6:
                    valid_ipv6.append(ip_str)
            except ValueError:
                pass

    dns_payload = {
        "a": valid_ipv4,
        "aaaa": valid_ipv6,
        "ns": [str(ns) for ns in dns_section.get("ns", []) if isinstance(ns, str)],
        "ttl": int(dns_section["ttl"]) if isinstance(dns_section.get("ttl"), int) else None,
    }

    whois_payload = {
        "registrar": str(reg) if reg else None,
        "created_at": clean_created,
        "domain_age_days": int(age_days) if (age_days is not None and age_days >= 0) else None,
    }

    network_payload = {
        "asn": int(network_section["asn"]) if isinstance(network_section.get("asn"), int) else None,
        "as_org": str(network_section["as_org"]) if network_section.get("as_org") else None,
        "country": country,
    }

    tls_payload = {
        "issuer": str(tls_section["issuer"]) if tls_section.get("issuer") else None,
        "not_before": clean_not_before,
        "cert_age_days": int(tls_section["cert_age_days"]) if (tls_section.get("cert_age_days") is not None and tls_section.get("cert_age_days") >= 0) else None,
    }

    effective_source = source if source in ("live", "cache", "unavailable") else "cache"

    return {
        "domain": str(data.get("domain", "")),
        "dns": dns_payload,
        "whois": whois_payload,
        "network": network_payload,
        "tls": tls_payload,
        "source": effective_source,
    }


class CachedInfrastructureProvider:
    """Triển khai sandbox.interface.InfrastructureProvider tuân thủ contract cho FastAPI."""

    def __init__(self, cache: DomainInfoCache | None = None):
        self.cache = cache or _GLOBAL_CACHE

    def lookup_cached(self, *, domain: str) -> dict[str, Any] | None:
        clean_domain = extract_hostname(domain)
        if not clean_domain:
            return None
        raw = self.cache.get(clean_domain)
        if not raw:
            return None
        return to_api_contract_format(raw, source="cache")


# -----------------------------------------------------------------------------
# 9. CLI DEMO TRA CỨU 10 TÊN MIỀN HỢP LỆ VÀ XUẤT MINH CHỨNG
# -----------------------------------------------------------------------------
SAMPLE_DOMAINS = [
    "example.com",
    "google.com",
    "github.com",
    "cloudflare.com",
    "wikipedia.org",
    "python.org",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "ietf.org",
]


def run_samples(output_path: str | None = None) -> list[dict[str, Any]]:
    """Tra cứu 10 tên miền hợp lệ và lưu file JSON minh chứng."""
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception as exc:
            logger.debug("Stdout reconfigure skipped: %s", exc)

    results = []
    print(f"[*] Bat dau tra cuu DNS & RDAP cho {len(SAMPLE_DOMAINS)} ten mien mau...")
    for idx, d in enumerate(SAMPLE_DOMAINS, 1):
        print(f"  [{idx}/{len(SAMPLE_DOMAINS)}] Dang truy van: {d} ...", end=" ", flush=True)
        info = get_domain_info(d, timeout=5.0, use_cache=False)
        rdap_st = info["rdap"]["status"]
        dns_st = info["dns"]["status"]
        age = info.get("domain_age_days")
        print(f"OK (DNS: {dns_st}, RDAP: {rdap_st}, Age: {age} days)")
        results.append(info)

    if output_path:
        out_file = os.path.abspath(output_path)
        os.makedirs(os.path.dirname(out_file), exist_ok=True)
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)
        print(f"[+] Da luu file ket qua tai: {out_file}")

    return results


if __name__ == "__main__":
    out_arg = sys.argv[1] if len(sys.argv) > 1 else "security/output/domain_info_samples.json"
    run_samples(out_arg)