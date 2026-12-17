"""Bộ cung cấp dữ liệu hạ tầng mạng (M3 Infrastructure Provider).

Tuân thủ nguyên tắc an toàn:
- `lookup_cached()` chỉ đọc từ cache precomputed (sandbox/infra_cache.json), không gọi mạng.
- `lookup_with_live_fallback()` dùng cho inference API: kiểm tra chống SSRF (chặn IP nội bộ/loopback),
  lưu cache TTL 24 giờ trong bộ nhớ và truy vấn nhanh RDAP/TLS với timeout ngắn khi cache miss.
"""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import time
from typing import Any
from urllib.request import Request, urlopen

ROOT_DIR = Path(__file__).resolve().parent.parent
CACHE_FILE = Path(__file__).resolve().parent / "infra_cache.json"
_LIVE_CACHE_TTL_SEC = 86400.0
_VN_SECOND_LEVEL = {
    "com.vn", "gov.vn", "edu.vn", "org.vn", "net.vn", "int.vn",
    "ac.vn", "biz.vn", "info.vn", "name.vn", "pro.vn", "health.vn",
}


class CachedInfrastructureProvider:
    """Cung cấp thông tin hạ tầng mạng từ bộ nhớ đệm an toàn."""

    def __init__(self, cache_path: Path | None = None) -> None:
        self.cache_path = cache_path or CACHE_FILE
        self._cache: dict[str, dict[str, Any]] = {}
        self._live_cache: dict[str, tuple[float, dict[str, Any] | None]] = {}
        self._load_cache()

    def _load_cache(self) -> None:
        if self.cache_path.exists():
            try:
                self._cache = json.loads(self.cache_path.read_text(encoding="utf-8"))
            except Exception:
                self._cache = {}

    def save_cache(self) -> None:
        self.cache_path.write_text(json.dumps(self._cache, indent=2, ensure_ascii=False), encoding="utf-8")

    def register(self, domain: str, data: dict[str, Any]) -> None:
        """Đăng ký thông tin hạ tầng mạng cho một domain."""
        clean_domain = domain.lower().strip().rstrip(".")
        self._cache[clean_domain] = data

    def lookup_cached(self, *, domain: str) -> dict[str, Any] | None:
        """Tra cứu thông tin hạ tầng từ cache. Trả về None nếu domain chưa có trong cache."""
        clean_domain = domain.lower().strip().rstrip(".")
        if clean_domain in self._cache:
            return self._cache[clean_domain]

        # Tra cứu theo hậu tố domain (ví dụ: sub.vietcombank.com.vn -> vietcombank.com.vn)
        for d, val in self._cache.items():
            if clean_domain.endswith("." + d) or clean_domain == d:
                return val

        return None

    @staticmethod
    def _registrable_domain(clean_domain: str) -> str:
        parts = [p for p in clean_domain.split(".") if p]
        if len(parts) <= 2:
            return clean_domain
        if ".".join(parts[-2:]) in _VN_SECOND_LEVEL and len(parts) >= 3:
            return ".".join(parts[-3:])
        return ".".join(parts[-2:])

    @staticmethod
    def _is_public_host(clean_domain: str) -> bool:
        if not clean_domain or "." not in clean_domain:
            return False
        if clean_domain == "localhost" or clean_domain.endswith((".local", ".internal", ".localhost")):
            return False
        try:
            infos = socket.getaddrinfo(clean_domain, 443, type=socket.SOCK_STREAM)
        except OSError:
            return False
        if not infos:
            return False
        for info in infos:
            ip_str = info[4][0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                return False
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
                or ip_obj.is_unspecified
            ):
                return False
        return True

    def lookup_with_live_fallback(self, *, domain: str, timeout: float = 2.0) -> dict[str, Any] | None:
        """Tra cứu cache trước; nếu chưa có và không bị tắt, thực hiện RDAP/TLS fallback có chống SSRF."""
        cached = self.lookup_cached(domain=domain)
        if cached is not None:
            return cached

        if os.environ.get("PHISHVN_DISABLE_LIVE_M3") == "1":
            return None

        clean_domain = domain.lower().strip().rstrip(".")
        now = time.monotonic()
        live_hit = self._live_cache.get(clean_domain)
        if live_hit is not None:
            ts, val = live_hit
            if (now - ts) < _LIVE_CACHE_TTL_SEC:
                return val

        if not self._is_public_host(clean_domain):
            self._live_cache[clean_domain] = (now, None)
            return None

        reg_domain = self._registrable_domain(clean_domain)
        domain_age_days: int | None = None
        tls_issuer = ""
        tls_valid = False
        cert_age_days: int | None = None

        # 1. RDAP registration date lookup
        try:
            req = Request(
                f"https://rdap.org/domain/{reg_domain}",
                headers={"User-Agent": "PhishVNGuard/1.0", "Accept": "application/rdap+json,application/json"},
            )
            with urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    payload = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
                    for ev in payload.get("events", []):
                        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                            dt_str = str(ev["eventDate"]).replace("Z", "+00:00")
                            reg_dt = datetime.fromisoformat(dt_str)
                            if reg_dt.tzinfo is None:
                                reg_dt = reg_dt.replace(tzinfo=timezone.utc)
                            domain_age_days = max(0, (datetime.now(timezone.utc) - reg_dt).days)
                            break
        except Exception:
            pass

        # 2. TLS certificate handshake inspection
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((clean_domain, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                    cert = ssock.getpeercert() or {}
                    tls_valid = True
                    for rdn in cert.get("issuer", ()):
                        for key, val in rdn:
                            if key in ("organizationName", "commonName") and val:
                                tls_issuer = str(val)
                                break
                        if tls_issuer:
                            break
                    not_before = cert.get("notBefore")
                    if not_before:
                        nb_dt = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        cert_age_days = max(0, (datetime.now(timezone.utc) - nb_dt).days)
        except Exception:
            pass

        if domain_age_days is None and not tls_valid:
            self._live_cache[clean_domain] = (now, None)
            return None

        result: dict[str, Any] = {
            "domain": reg_domain,
            "dns": {"resolved": True},
            "whois": {"domain_age_days": domain_age_days if domain_age_days is not None else -1},
            "tls": {
                "valid": tls_valid,
                "issuer": tls_issuer,
                "cert_age_days": cert_age_days if cert_age_days is not None else -1,
            },
            "source": "live_rdap_tls_fallback",
        }
        self._live_cache[clean_domain] = (now, result)
        return result


# Khởi tạo singleton dùng chung
infrastructure_provider = CachedInfrastructureProvider()
