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
    """Thực hiện truy vấn DNS A, NS, MX, AAAA bằng dnspython với timeout an toàn.

    Không bao giờ quăng ngoại lệ ra ngoài; luôn trả về dict chuẩn hóa.
    """
    result: dict[str, Any] = {
        "a": [],
        "aaaa": [],
        "ns": [],
        "mx": [],
        "ttl": None,
        "status": "success",
        "error": None,
    }

    is_valid, reason = validate_domain_name(domain)
    if not is_valid and reason != "IS_PUBLIC_IP":
        result["status"] = "skipped"
        result["error"] = reason
        return result

    resolver = dns.resolver.Resolver()
    resolver.lifetime = max(1.0, float(timeout))
    resolver.timeout = max(1.0, float(timeout))

    # Danh sách record cần tra cứu
    query_types = [
        ("A", "a"),
        ("AAAA", "aaaa"),
        ("NS", "ns"),
        ("MX", "mx"),
    ]

    has_any_answer = False
    all_nxdomain = False

    for rtype, key in query_types:
        try:
            answers = resolver.resolve(domain, rtype, lifetime=timeout)
            if answers:
                has_any_answer = True
                if result["ttl"] is None and hasattr(answers, "rrset") and answers.rrset is not None:
                    result["ttl"] = answers.rrset.ttl

                if rtype == "MX":
                    # Chuẩn hóa MX thành danh sách tên mail server (sắp xếp theo priority)
                    sorted_mx = sorted(answers, key=lambda x: getattr(x, "preference", 0))
                    result[key] = [str(r.exchange).rstrip(".").lower() for r in sorted_mx]
                else:
                    result[key] = sorted(list({str(r).rstrip(".").lower() for r in answers}))
        except dns.resolver.NXDOMAIN:
            all_nxdomain = True
        except dns.resolver.NoAnswer:
            # Tên miền có tồn tại nhưng không có record loại này (ví dụ không có MX hoặc AAAA)
            pass
        except dns.resolver.Timeout:
            if result["status"] == "success":
                result["status"] = "timeout"
                result["error"] = f"DNS_TIMEOUT_ON_{rtype}"
        except dns.exception.DNSException as exc:
            if result["status"] == "success":
                result["status"] = "error"
                result["error"] = f"DNS_{type(exc).__name__}"
        except Exception as exc:
            if result["status"] == "success":
                result["status"] = "error"
                result["error"] = f"DNS_UNEXPECTED_{type(exc).__name__}"

    if all_nxdomain and not has_any_answer:
        result["status"] = "nxdomain"
        result["error"] = "DOMAIN_NOT_FOUND_NXDOMAIN"
    elif not has_any_answer and result["status"] == "success":
        result["status"] = "no_answer"
        result["error"] = "NO_DNS_RECORDS_FOUND"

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
    """Thực hiện HTTP fetch tới RDAP bootstrap với kiểm soát chuyển hướng chặt chẽ:
    1. Endpoint khởi đầu luôn cố định tại DEFAULT_RDAP_BOOTSTRAP (https://rdap.org/domain/{domain}).
       Tuyệt đối không nhận URL tùy ý từ người dùng làm endpoint.
    2. Tắt auto redirect (follow_redirects=False).
    3. Xác thực từng đích chuyển hướng qua is_safe_redirect_target().
    4. Giới hạn tối đa MAX_RDAP_REDIRECTS (3 lần).
    5. Giới hạn kích thước response tối đa MAX_RDAP_RESPONSE_BYTES (512 KB).
    6. Timeout độc lập, không làm treo ứng dụng.

    Trả về: (http_status, json_dict | None, error_code | None)
    """
    current_url = f"{DEFAULT_RDAP_BOOTSTRAP}{domain}"
    redirect_count = 0
    headers = {
        "Accept": "application/rdap+json, application/json",
        "User-Agent": "PhishVN-Guard-M3-RDAP/1.0",
        "Accept-Encoding": "identity",
    }

    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            while True:
                # 1. Xác thực an toàn URL trước mỗi request
                is_safe, reason = is_safe_redirect_target(current_url)
                if not is_safe:
                    return 400, None, reason

                try:
                    # stream() ensures the body is never eagerly downloaded.
                    with client.stream("GET", current_url, headers=headers) as resp:
                        if resp.status_code in (301, 302, 303, 307, 308):
                            redirect_count += 1
                            if redirect_count > MAX_RDAP_REDIRECTS:
                                return 400, None, "RDAP_TOO_MANY_REDIRECTS"
                            location = resp.headers.get("Location")
                            if not location:
                                return 400, None, "RDAP_INVALID_REDIRECT_NO_LOCATION"
                            current_url = urljoin(current_url, location)
                            continue

                        if resp.status_code == 404:
                            return 404, None, "RDAP_404_NOT_FOUND"
                        if resp.status_code == 429:
                            return 429, None, "RDAP_429_RATE_LIMITED"
                        if resp.status_code != 200:
                            return resp.status_code, None, f"RDAP_HTTP_{resp.status_code}"

                        content_length = resp.headers.get("Content-Length")
                        if content_length and content_length.isdigit() and int(content_length) > MAX_RDAP_RESPONSE_BYTES:
                            return 413, None, "RDAP_RESPONSE_TOO_LARGE"

                        # Enforce actual byte count even when Content-Length is absent/incorrect.
                        # iter_raw counts transferred bytes; do not buffer the whole response.
                        # Identity encoding avoids compressed response expansion surprises.
                        body = bytearray()
                        for chunk in resp.iter_raw(chunk_size=16_384):
                            if len(body) + len(chunk) > MAX_RDAP_RESPONSE_BYTES:
                                return 413, None, "RDAP_RESPONSE_TOO_LARGE"
                            body.extend(chunk)
                        try:
                            data = json.loads(body)
                            if isinstance(data, dict):
                                return 200, data, None
                            return 500, None, "RDAP_INVALID_JSON_TYPE"
                        except (ValueError, UnicodeDecodeError):
                            return 500, None, "RDAP_INVALID_JSON_RESPONSE"
                except httpx.TimeoutException:
                    return 408, None, "RDAP_QUERY_TIMEOUT"
                except httpx.RequestError as exc:
                    return 500, None, f"RDAP_NETWORK_ERROR_{type(exc).__name__}"
    except Exception as exc:
        return 500, None, f"RDAP_CLIENT_ERROR_{type(exc).__name__}"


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
    """Tra cứu ASN từ địa chỉ IP qua dịch vụ công cộng ip-api.com với timeout nghiêm ngặt."""
    asn_info: dict[str, Any] = {
        "asn": None,
        "as_org": None,
        "country": None,
        "status": "skipped",
        "error": None,
    }

    if not ip:
        asn_info["error"] = "NO_IP_PROVIDED"
        return asn_info

    try:
        parsed_ip = ipaddress.ip_address(ip)
        if parsed_ip.is_private or parsed_ip.is_loopback:
            asn_info["error"] = "PRIVATE_OR_LOOPBACK_IP"
            return asn_info
    except ValueError:
        asn_info["error"] = "INVALID_IP"
        return asn_info

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,message,countryCode,as,asname"
        with httpx.Client(timeout=timeout) as client:
            res = client.get(url)
            if res.status_code == 200:
                data = res.json()
                if data.get("status") == "success":
                    as_raw = data.get("as", "")
                    asn_num = None
                    if as_raw.startswith("AS"):
                        candidate = as_raw.split(" ")[0][2:]
                        if candidate.isdigit():
                            asn_num = int(candidate)

                    asn_info["asn"] = asn_num
                    asn_info["as_org"] = data.get("asname") or (as_raw.split(" ", 1)[1] if " " in as_raw else None)
                    country = data.get("countryCode")
                    asn_info["country"] = str(country).upper() if country and len(country) == 2 else None
                    asn_info["status"] = "success"
                else:
                    asn_info["status"] = "error"
                    asn_info["error"] = data.get("message", "IP_API_FAILED")
    except Exception as exc:
        asn_info["status"] = "error"
        asn_info["error"] = f"ASN_QUERY_{type(exc).__name__}"

    return asn_info


def query_tls_cert(hostname: str, port: int = 443, timeout: float = 2.5) -> dict[str, Any]:
    """Lấy thông tin đơn vị phát hành chứng chỉ TLS (CA Issuer) và ngày cấp qua port 443."""
    tls_info: dict[str, Any] = {
        "issuer": None,
        "not_before": None,
        "cert_age_days": None,
        "status": "success",
        "error": None,
    }

    is_valid, reason = validate_domain_name(hostname)
    if not is_valid and reason != "IS_PUBLIC_IP":
        tls_info["status"] = "skipped"
        tls_info["error"] = reason
        return tls_info

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    tls_info["status"] = "no_cert"
                    return tls_info

                # 1. Trích xuất CA Issuer
                issuer_tuples = cert.get("issuer", ())
                for rdn in issuer_tuples:
                    for key, val in rdn:
                        if key == "organizationName":
                            tls_info["issuer"] = val
                            break
                        if key == "commonName" and not tls_info["issuer"]:
                            tls_info["issuer"] = val

                # 2. Trích xuất notBefore và tính cert_age_days
                not_before = cert.get("notBefore")
                if not_before:
                    try:
                        # Format OpenSSL: 'Aug 14 00:00:00 2026 GMT'
                        dt = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        tls_info["not_before"] = dt.isoformat()
                        delta = (datetime.now(timezone.utc) - dt).days
                        tls_info["cert_age_days"] = max(0, delta)
                    except Exception as exc:
                        logger.debug("Failed to parse cert notBefore date: %s", exc)
    except Exception as exc:
        tls_info["status"] = "error"
        tls_info["error"] = f"TLS_{type(exc).__name__}"

    return tls_info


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

    # 2. Tra cứu RDAP (Nguồn dữ liệu đăng ký chính thức)
    rdap_data = query_rdap(domain, timeout=timeout)

    # 3. Tra cứu WHOIS bổ sung (nếu được yêu cầu hoặc khi RDAP không có)
    whois_data: dict[str, Any] | None = None
    if include_whois_fallback or rdap_data.get("status") in {"not_found", "error"}:
        whois_data = query_whois_supplementary(domain)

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
