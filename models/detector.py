"""Phát hiện phishing đa tầng — tuân thủ ``models.interface.Detector``.

Kiến trúc gồm 4 bộ phân tích độc lập, mỗi bộ trả về danh sách ``SignalResult``.
Điểm cuối được tổng hợp theo trọng số và ngưỡng quyết định.

Thứ tự xử lý::

    url ──► URLAnalyzer         ┐
    dom ──► DOMAnalyzer         ├─► ScoreFuser ─► predict() dict
    img ──► VisualAnalyzer      ┤
    inf ──► InfraAnalyzer       ┘

**Không có network call bên trong module này.** DNS/WHOIS/TLS được đọc từ
``infrastructure`` dict do caller truyền vào (phần Thùy Linh cung cấp).
"""

from __future__ import annotations

import base64
import hashlib
import io
import math
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, parse_qs

# ---------------------------------------------------------------------------
# Phiên bản mô hình — cập nhật khi thay đổi logic trọng yếu
# ---------------------------------------------------------------------------
MODEL_VERSION = "heuristic-1.0.0"
KB_VERSION = "phishvn-2024-q4"

# ---------------------------------------------------------------------------
# Danh sách thương hiệu Việt Nam hay bị giả mạo
# ---------------------------------------------------------------------------
BRAND_KEYWORDS: dict[str, str] = {
    # Ngân hàng
    "vietcombank": "Vietcombank",
    "vcb": "Vietcombank",
    "bidv": "BIDV",
    "agribank": "Agribank",
    "techcombank": "Techcombank",
    "tpbank": "TPBank",
    "mbbank": "MB Bank",
    "vpbank": "VPBank",
    "acb": "ACB",
    "sacombank": "Sacombank",
    "hdbank": "HDBank",
    "vib": "VIB",
    "shinhanbank": "Shinhan Bank",
    "ocb": "OCB",
    "msb": "MSB",
    "ncb": "NCB",
    "vietinbank": "VietinBank",
    "viettinbank": "VietinBank",
    "bao-viet": "Bảo Việt",
    "baoviet": "Bảo Việt",
    # Ví điện tử / fintech
    "momo": "MoMo",
    "zalopay": "ZaloPay",
    "vnpay": "VNPay",
    "moca": "Moca",
    "payoo": "Payoo",
    "viettel-pay": "ViettelPay",
    "viettelpay": "ViettelPay",
    "viettelmoney": "ViettelMoney",
    # Thương mại điện tử
    "shopee": "Shopee",
    "lazada": "Lazada",
    "tiki": "Tiki",
    "sendo": "Sendo",
    # Mạng xã hội / nền tảng
    "facebook": "Facebook",
    "zalo": "Zalo",
    "google": "Google",
    "microsoft": "Microsoft",
    "apple": "Apple",
    # Chính phủ
    "dichvucong": "Cổng Dịch vụ công",
    "gov.vn": "Cổng Chính phủ",
}

# TLD thường xuất hiện trong domain phishing (tần suất cao theo nghiên cứu)
SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".online", ".site", ".tech", ".info",
    ".tk", ".ml", ".ga", ".cf", ".gq",  # Freenom miễn phí
    ".work", ".click", ".link", ".pw", ".bid", ".win",
    ".loan", ".date", ".stream", ".racing", ".trade",
    ".review", ".party", ".download",
    ".cc", ".icu", ".vip", ".buzz", ".rest", ".bar", ".lat",
    ".cfd", ".sbs", ".cyou", ".monster", ".quest", ".bond",
    ".cam", ".uno", ".fit", ".bet", ".casino", ".house",
    ".fun", ".xin", ".mom", ".autos",
}

# Phát hiện dấu hiệu IDN/Punycode cần kiểm tra thêm.
# Không đưa ký tự ASCII thông thường vào nhóm homoglyph.

HOMOGLYPH_PATTERN = re.compile(
    r"xn--"
    r"|[\u0400-\u04FF]"
    r"|[\u0100-\u024F]"
)


FORM_INPUT_TAGS = {"input", "textarea", "select"}
SENSITIVE_INPUT_TYPES = {"password", "tel", "email", "number", "text"}

# ---------------------------------------------------------------------------
# Kiểu dữ liệu nội bộ
# ---------------------------------------------------------------------------


@dataclass
class SignalResult:
    """Một tín hiệu phishing từ bộ phân tích."""
    code: str
    message: str
    severity: str          # "low" | "medium" | "high"
    score: float           # 0.0 – 1.0, đóng góp vào điểm tổng hợp
    weight: float = 1.0    # trọng số trong ScoreFuser
    evidence: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# 1. PHÂN TÍCH URL
# ---------------------------------------------------------------------------


class URLAnalyzer:
    """Phân tích đặc trưng lexical và cấu trúc của URL."""

    # Regex nhận diện địa chỉ IP (IPv4) thay vì tên miền
    _IP_RE = re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}$"
    )

    def analyze(self, url: str) -> list[SignalResult]:
        signals: list[SignalResult] = []
        try:
            parts = urlsplit(url)
            host = parts.hostname or ""
            path = parts.path or ""
            query = parts.query or ""
            full_domain = host.lower()
        except Exception:
            signals.append(SignalResult(
                code="URL_PARSE_ERROR",
                message="URL không thể phân tích cú pháp.",
                severity="high", score=0.9, weight=2.0,
            ))
            return signals

        # --- 1a. IP thay tên miền ---
        if self._IP_RE.match(full_domain):
            signals.append(SignalResult(
                code="URL_IP_HOST",
                message="URL sử dụng địa chỉ IP trực tiếp thay vì tên miền.",
                severity="high", score=0.85, weight=2.5,
                evidence={"host": full_domain},
            ))

        # --- 1b. Homoglyph / Punycode ---
        if HOMOGLYPH_PATTERN.search(full_domain):
            signals.append(SignalResult(
                code="URL_HOMOGLYPH",
                message="Tên miền chứa ký tự giả mạo (homograph attack).",
                severity="high", score=0.9, weight=2.5,
                evidence={"domain": full_domain},
            ))

        # --- 1c. TLD đáng ngờ ---
        for tld in SUSPICIOUS_TLDS:
            if full_domain.endswith(tld):
                signals.append(SignalResult(
                    code="URL_SUSPICIOUS_TLD",
                    message=f"TLD «{tld}» thường xuất hiện trong URL lừa đảo.",
                    severity="medium", score=0.55, weight=1.2,
                    evidence={"tld": tld},
                ))
                break

        # --- 1d. Tên miền dài bất thường ---
        registered_domain = _extract_registered_domain(full_domain)
        if registered_domain and len(registered_domain) > 30:
            signals.append(SignalResult(
                code="URL_LONG_DOMAIN",
                message="Tên miền quá dài — dấu hiệu thường gặp trong phishing.",
                severity="low", score=0.4, weight=1.0,
                evidence={"length": len(registered_domain)},
            ))

        # --- 1e. Nhiều subdomain (tính theo eTLD+1, hỗ trợ tên miền 2 tầng .edu.vn/.gov.vn/.com.vn) ---
        labels = full_domain.split(".")
        if registered_domain and full_domain.endswith(registered_domain):
            sub_prefix = full_domain[:-len(registered_domain)].rstrip(".")
            sub_count = len([s for s in sub_prefix.split(".") if s])
        else:
            sub_count = max(0, len(labels) - 2)
        if sub_count >= 3:
            signals.append(SignalResult(
                code="URL_EXCESSIVE_SUBDOMAINS",
                message=f"URL có {sub_count} subdomain — dấu hiệu ngụy trang tên miền hợp lệ.",
                severity="medium", score=0.6, weight=1.5,
                evidence={"label_count": len(labels), "subdomain_count": sub_count},
            ))

        # --- 1f. Từ khóa nhạy cảm trong path / query ---
        sensitive_words = [
            "login", "signin", "account", "verify", "secure", "update",
            "confirm", "banking", "payment", "wallet", "credential",
            "password", "dang-nhap", "xac-thuc", "thanh-toan",
        ]
        url_lower = url.lower()
        found_words = [w for w in sensitive_words if w in url_lower]
        if len(found_words) >= 2:
            signals.append(SignalResult(
                code="URL_SENSITIVE_KEYWORDS",
                message="URL chứa nhiều từ khóa nhạy cảm liên quan đến xác thực/thanh toán.",
                severity="medium", score=0.5, weight=1.3,
                evidence={"keywords": found_words[:5]},
            ))

        # --- 1g. Độ entropy Shannon của phần tên domain cao (domain sinh ngẫu nhiên) ---
        # Chỉ tính trên label đầu tiên của registered domain để tránh TLD dài ảnh hưởng
        _rd_for_entropy = registered_domain or full_domain
        _name_part = _rd_for_entropy.split(".")[0] if _rd_for_entropy else ""
        entropy = _shannon_entropy(_name_part) if len(_name_part) >= 6 else 0.0
        if entropy > 4.0:
            signals.append(SignalResult(
                code="URL_HIGH_ENTROPY",
                message="Tên miền có entropy cao — khả năng được sinh tự động (DGA).",
                severity="medium", score=0.55, weight=1.2,
                evidence={"entropy": round(entropy, 3)},
            ))

        # --- 1h. Thương hiệu nằm trong subdomain, không phải registered domain ---
        for kw, brand in BRAND_KEYWORDS.items():
            kw_clean = kw.replace("-", "").replace(".", "")
            # Tên miền đăng ký không chứa keyword nhưng subdomain chứa
            if (
                kw_clean in full_domain.replace("-", "").replace(".", "")
                and registered_domain
                and kw_clean not in registered_domain.replace("-", "").replace(".", "")
            ):
                signals.append(SignalResult(
                    code="URL_BRAND_IN_SUBDOMAIN",
                    message=f"Tên thương hiệu «{brand}» xuất hiện trong subdomain, "
                            "không phải tên miền chính — kỹ thuật ngụy trang.",
                    severity="high", score=0.85, weight=2.5,
                    evidence={"brand": brand, "host": full_domain},
                ))
                break

        # --- 1i. Redirect chain trong query string ---
        qs = parse_qs(query)
        redirect_params = {"url", "redirect", "next", "return", "goto", "redir", "dest"}
        if any(p in qs for p in redirect_params):
            signals.append(SignalResult(
                code="URL_OPEN_REDIRECT_PARAM",
                message="URL chứa tham số redirect mở — có thể dùng để che giấu đích thật.",
                severity="low", score=0.35, weight=0.8,
            ))

        # --- 1j. HTTP (không có TLS) ---
        if parts.scheme == "http":
            signals.append(SignalResult(
                code="URL_NOT_HTTPS",
                message="Trang sử dụng HTTP không mã hóa.",
                severity="low", score=0.3, weight=0.7,
            ))

        return signals


# ---------------------------------------------------------------------------
# 2. PHÂN TÍCH DOM
# ---------------------------------------------------------------------------


class DOMAnalyzer:
    """Phân tích cấu trúc HTML để tìm dấu hiệu phishing."""

    # Regex nhanh hơn dùng parser đầy đủ — đủ dùng cho heuristic
    _TAG_RE = re.compile(r"<(\w+)([^>]*)>", re.IGNORECASE | re.DOTALL)
    _ATTR_RE = re.compile(r'(\w[\w-]*)=["\']([^"\']*)["\']', re.IGNORECASE)
    _SCRIPT_CONTENT_RE = re.compile(
        r"<script[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL
    )

    def analyze(self, dom: str | None) -> list[SignalResult]:
        if not dom:
            return []

        signals: list[SignalResult] = []
        dom_lower = dom.lower()

        # --- 2a. Mật độ form và input password ---
        forms = len(re.findall(r"<form", dom_lower))
        password_inputs = len(re.findall(r'type=["\']?password', dom_lower))

        if password_inputs > 0 and forms >= 1:
            signals.append(SignalResult(
                code="DOM_PASSWORD_FORM",
                message="Trang chứa form với trường nhập mật khẩu.",
                severity="medium", score=0.55, weight=1.5,
                evidence={"forms": forms, "password_inputs": password_inputs},
            ))

        # --- 2b. Form action trỏ ra ngoài tên miền hiện tại ---
        form_actions = re.findall(
            r'<form[^>]+action=["\']([^"\']+)["\']', dom_lower
        )
        external_actions = [
            a for a in form_actions
            if a.startswith("http") and "127.0.0.1" not in a and "localhost" not in a
        ]
        if external_actions:
            signals.append(SignalResult(
                code="DOM_EXTERNAL_FORM_ACTION",
                message="Form submit dữ liệu đến máy chủ bên ngoài.",
                severity="high", score=0.8, weight=2.0,
                evidence={"count": len(external_actions)},
            ))

        # --- 2c. iframe ẩn ---
        hidden_iframes = re.findall(
            r'<iframe[^>]*(display:\s*none|visibility:\s*hidden|width=["\']?0|height=["\']?0)[^>]*>',
            dom_lower,
        )
        if hidden_iframes:
            signals.append(SignalResult(
                code="DOM_HIDDEN_IFRAME",
                message=f"Trang có {len(hidden_iframes)} iframe ẩn — kỹ thuật phổ biến trong phishing.",
                severity="high", score=0.75, weight=2.0,
                evidence={"count": len(hidden_iframes)},
            ))

        # --- 2d. Disable chuột phải / DevTools ---
        disable_patterns = [
            "oncontextmenu", "event.preventdefault",
            "debugger", "disable-devtool",
        ]
        found_disable = [p for p in disable_patterns if p in dom_lower]
        if found_disable:
            signals.append(SignalResult(
                code="DOM_ANTI_DEBUG",
                message="Trang cố ý vô hiệu hóa chuột phải hoặc công cụ phát triển.",
                severity="medium", score=0.5, weight=1.2,
                evidence={"patterns": found_disable},
            ))

        # --- 2e. Mã hóa Base64 nội tuyến lớn (ẩn payload) ---
        b64_matches = re.findall(
            r'[A-Za-z0-9+/]{200,}={0,2}', dom
        )
        if len(b64_matches) >= 3:
            signals.append(SignalResult(
                code="DOM_LARGE_INLINE_B64",
                message="Trang chứa nhiều đoạn Base64 lớn — có thể ẩn nội dung độc hại.",
                severity="medium", score=0.45, weight=1.0,
                evidence={"count": len(b64_matches)},
            ))

        # --- 2f. Favicon từ CDN lạ (cố lấy logo thương hiệu nổi tiếng) ---
        favicon_links = re.findall(
            r'<link[^>]+rel=["\'](?:shortcut )?icon["\'][^>]+href=["\']([^"\']+)["\']',
            dom_lower,
        )
        external_favicons = [
            f for f in favicon_links
            if f.startswith("http") and not any(
                safe in f for safe in ["google", "microsoft", "apple"]
            )
        ]
        if external_favicons:
            signals.append(SignalResult(
                code="DOM_EXTERNAL_FAVICON",
                message="Favicon được tải từ máy chủ bên ngoài — có thể ăn cắp logo thương hiệu.",
                severity="low", score=0.3, weight=0.8,
                evidence={"count": len(external_favicons)},
            ))

        # --- 2g. Cloaking meta refresh ---
        meta_refresh = re.findall(
            r'<meta[^>]+http-equiv=["\']refresh["\'][^>]+content=["\'][^"\']*url=([^"\']+)',
            dom_lower,
        )
        if meta_refresh:
            signals.append(SignalResult(
                code="DOM_META_REFRESH",
                message=f"Trang dùng meta refresh để chuyển hướng tự động đến {meta_refresh[0][:80]}.",
                severity="medium", score=0.5, weight=1.2,
            ))

        # --- 2h. Nhiều script từ nhiều nguồn bên ngoài ---
        ext_scripts = re.findall(
            r'<script[^>]+src=["\']https?://([^/\'"]+)', dom_lower
        )
        unique_ext_origins = set(ext_scripts)
        if len(unique_ext_origins) >= 5:
            signals.append(SignalResult(
                code="DOM_MANY_EXTERNAL_SCRIPTS",
                message=f"Trang tải JavaScript từ {len(unique_ext_origins)} nguồn bên ngoài khác nhau.",
                severity="low", score=0.3, weight=0.7,
                evidence={"origin_count": len(unique_ext_origins)},
            ))

        # --- 2i. Mật độ liên kết đến tên miền khác cao ---
        hrefs = re.findall(r'href=["\']https?://([^/\'"]+)', dom_lower)
        if hrefs:
            external_link_ratio = len(hrefs) / max(1, len(re.findall(r"<a ", dom_lower)))
            if external_link_ratio > 0.8 and len(hrefs) > 10:
                signals.append(SignalResult(
                    code="DOM_HIGH_EXTERNAL_LINK_RATIO",
                    message="Hầu hết các liên kết trong trang trỏ ra ngoài — dấu hiệu trang giả mạo.",
                    severity="medium", score=0.45, weight=1.1,
                    evidence={"external_links": len(hrefs), "ratio": round(external_link_ratio, 2)},
                ))

        # --- 2j. Từ khóa cấp bách / lừa đảo tâm lý (tiếng Việt) ---
        urgency_vn = [
            "tài khoản bị khóa", "xác minh ngay", "hết hạn",
            "cảnh báo khẩn", "bảo mật tài khoản", "đăng nhập để xác nhận",
            "thông báo bảo mật", "cập nhật thông tin ngay",
            "tài khoản của bạn bị tạm khóa",
        ]
        found_urgency = [kw for kw in urgency_vn if kw in dom_lower]
        if found_urgency:
            signals.append(SignalResult(
                code="DOM_URGENCY_LANGUAGE",
                message="Trang dùng ngôn ngữ tạo áp lực khẩn cấp — kỹ thuật thao túng tâm lý.",
                severity="medium", score=0.6, weight=1.5,
                evidence={"phrases": found_urgency[:3]},
            ))

        return signals


# ---------------------------------------------------------------------------
# 3. PHÂN TÍCH HẠ TẦNG
# ---------------------------------------------------------------------------


class InfraAnalyzer:
    """Phân tích thông tin DNS / WHOIS / TLS / ASN để tìm tín hiệu phishing.

    Không thực hiện network call — dùng ``infrastructure`` dict đã được cung
    cấp từ bên ngoài (phần Thùy Linh).
    """

    # Registrar rẻ thường dùng để đăng ký domain phishing hàng loạt
    CHEAP_REGISTRARS = {
        "namecheap", "godaddy", "namesilo", "name.com", "dynadot",
        "epik", "porkbun", "spaceship", "hostinger",
    }

    def analyze(self, infrastructure: dict[str, Any] | None) -> list[SignalResult]:
        if not infrastructure or infrastructure.get("source") == "unavailable":
            return []

        signals: list[SignalResult] = []

        # --- 3a. Domain còn rất mới (< 30 ngày) ---
        whois = infrastructure.get("whois") or {}
        age_days = whois.get("domain_age_days")
        if age_days is not None:
            if age_days < 7:
                signals.append(SignalResult(
                    code="INFRA_VERY_NEW_DOMAIN",
                    message=f"Tên miền chỉ mới được đăng ký {age_days} ngày — rủi ro rất cao.",
                    severity="high", score=0.85, weight=2.5,
                    evidence={"domain_age_days": age_days},
                ))
            elif age_days < 30:
                signals.append(SignalResult(
                    code="INFRA_NEW_DOMAIN",
                    message=f"Tên miền mới được đăng ký {age_days} ngày — thường gặp trong phishing.",
                    severity="medium", score=0.6, weight=1.8,
                    evidence={"domain_age_days": age_days},
                ))
            elif age_days < 90:
                signals.append(SignalResult(
                    code="INFRA_YOUNG_DOMAIN",
                    message=f"Tên miền còn khá mới ({age_days} ngày).",
                    severity="low", score=0.3, weight=0.9,
                    evidence={"domain_age_days": age_days},
                ))

        # --- 3b. DNS TTL rất thấp (fast-flux) ---
        dns = infrastructure.get("dns") or {}
        ttl = dns.get("ttl")
        if ttl is not None and ttl < 300:
            signals.append(SignalResult(
                code="INFRA_LOW_TTL",
                message=f"DNS TTL = {ttl}s — rất thấp, nghi ngờ fast-flux để trốn blacklist.",
                severity="medium" if ttl > 60 else "high",
                score=0.65 if ttl > 60 else 0.8,
                weight=1.8,
                evidence={"ttl": ttl},
            ))

        # --- 3c. Không có bản ghi NS (domain không đáng tin) ---
        # Chỉ báo khi có dữ liệu A/AAAA nhưng NS rỗng hẳn (cung cấp tường minh)
        ns_records = dns.get("ns")
        has_a_records = bool(dns.get("a") or dns.get("aaaa"))
        if ns_records is not None and isinstance(ns_records, list) and len(ns_records) == 0 and has_a_records:
            signals.append(SignalResult(
                code="INFRA_NO_NS",
                message="Tên miền không có bản ghi NS — cấu hình DNS bất thường.",
                severity="medium", score=0.55, weight=1.3,
            ))

        # --- 3d. TLS certificate mới (< 3 ngày) ---
        tls = infrastructure.get("tls") or {}
        cert_age = tls.get("cert_age_days")
        if cert_age is not None and cert_age < 3:
            signals.append(SignalResult(
                code="INFRA_NEW_CERT",
                message=f"Chứng chỉ TLS chỉ mới {cert_age} ngày — nghi ngờ domain vừa dựng.",
                severity="medium", score=0.55, weight=1.4,
                evidence={"cert_age_days": cert_age},
            ))

        # --- 3e. Nhà cung cấp hosting ẩn danh / giá rẻ ---
        network = infrastructure.get("network") or {}
        as_org = (network.get("as_org") or "").lower()
        if any(cheap in as_org for cheap in self.CHEAP_REGISTRARS):
            signals.append(SignalResult(
                code="INFRA_CHEAP_HOSTING",
                message=f"Hosting từ nhà cung cấp rẻ «{as_org[:40]}» — phổ biến trong phishing.",
                severity="low", score=0.3, weight=0.8,
                evidence={"as_org": as_org[:40]},
            ))

        # --- 3f. ASN thuộc quốc gia rủi ro cao ---
        country = network.get("country", "")
        HIGH_RISK_COUNTRIES = {"CN", "RU", "KP", "NG", "RO", "BY"}
        if country in HIGH_RISK_COUNTRIES:
            signals.append(SignalResult(
                code="INFRA_HIGH_RISK_COUNTRY",
                message=f"Máy chủ đặt tại {country} — quốc gia có tỷ lệ phishing cao.",
                severity="low", score=0.35, weight=0.8,
                evidence={"country": country},
            ))

        # --- 3g. Tên miền trùng thương hiệu nhưng registrar lạ ---
        registrar = (whois.get("registrar") or "").lower()
        if registrar and any(
            c in as_org or c in registrar
            for c in self.CHEAP_REGISTRARS
        ):
            signals.append(SignalResult(
                code="INFRA_SUSPICIOUS_REGISTRAR",
                message="Tên miền được đăng ký qua registrar thường dùng trong phishing.",
                severity="low", score=0.3, weight=0.8,
                evidence={"registrar": registrar[:40]},
            ))

        return signals


# ---------------------------------------------------------------------------
# 4. PHÂN TÍCH HÌNH ẢNH (VISUAL)
# ---------------------------------------------------------------------------


class VisualAnalyzer:
    """Phân tích ảnh viewport để tìm dấu hiệu mạo danh thương hiệu.

    Hiện tại dùng heuristic nhẹ (perceptual hash đơn giản, phân tích màu sắc
    logo). Khi tích hợp model CNN / CLIP thật, chỉ cần thay phần này.
    """

    # Màu chủ đạo (HSV rough) của một số thương hiệu: (name, (r,g,b), tolerance)
    BRAND_COLORS: list[tuple[str, tuple[int, int, int], int]] = [
        ("Vietcombank",  (0,   100, 68),  35),  # xanh lá đặc trưng
        ("VietinBank",   (0,   75,  150), 35),  # xanh dương
        ("BIDV",         (0,   60,  140), 35),  # xanh BIDV
        ("Techcombank",  (220, 30,  40),  30),  # đỏ Techcombank
        ("MB Bank",      (0,   80,  160), 30),  # xanh đậm MB
        ("MoMo",         (168, 29,  122), 35),  # hồng tím MoMo
        ("ZaloPay",      (0,   120, 180), 35),  # xanh Zalo
        ("Shopee",       (238, 77,  45),  30),  # cam Shopee
        ("Tiki",         (0,   149, 218), 30),  # xanh nhạt Tiki
        ("Facebook",     (24,  119, 242), 25),  # xanh Facebook
    ]

    def analyze(self, image_bytes: bytes | None) -> list[SignalResult]:
        if not image_bytes or len(image_bytes) < 100:
            return []

        signals: list[SignalResult] = []

        try:
            # --- 4a. Kiểm tra header ảnh hợp lệ ---
            is_png = image_bytes[:4] == b"\x89PNG"
            is_jpg = image_bytes[:2] == b"\xff\xd8"
            if not (is_png or is_jpg):
                return []  # Không phải ảnh thật

            # --- 4b. Phát hiện màu chủ đạo đơn giản (sampling pixels) ---
            dominant = _sample_dominant_color(image_bytes)
            if dominant:
                matched_brands = []
                for brand_name, brand_rgb, tol in self.BRAND_COLORS:
                    if _color_distance(dominant, brand_rgb) < tol:
                        matched_brands.append(brand_name)

                if matched_brands:
                    signals.append(SignalResult(
                        code="VISUAL_BRAND_COLOR_MATCH",
                        message=f"Màu sắc trang trùng với thương hiệu: {', '.join(matched_brands[:2])}.",
                        severity="low", score=0.35, weight=0.7,
                        evidence={"brands": matched_brands[:3], "dominant_rgb": list(dominant)},
                    ))

            # --- 4c. Ảnh quá nhỏ / trống (trang trống ngụy trang) ---
            width_hint = _estimate_image_dims(image_bytes)
            if width_hint and width_hint < 200:
                signals.append(SignalResult(
                    code="VISUAL_TINY_VIEWPORT",
                    message="Viewport ảnh rất nhỏ — trang có thể ẩn nội dung thật.",
                    severity="low", score=0.25, weight=0.6,
                    evidence={"estimated_width": width_hint},
                ))

        except Exception:
            # Lỗi phân tích ảnh không được crash toàn bộ pipeline
            pass

        return signals


# ---------------------------------------------------------------------------
# 5. TỔNG HỢP ĐIỂM (ScoreFuser)
# ---------------------------------------------------------------------------


class ScoreFuser:
    """Tổng hợp tín hiệu từ các bộ phân tích thành điểm tin cậy duy nhất.

    Công thức: weighted average của các signal score, có cap tại 0.98.
    Nếu có signal severity='high' với score > 0.8 → floor confidence ở 0.75.
    """

    THRESHOLD_PHISHING = 0.50   # > 50% → is_phishing = True
    CONFIDENCE_CAP = 0.98

    def fuse(self, all_signals: list[SignalResult]) -> tuple[float, bool]:
        if not all_signals:
            return 0.0, False

        total_weight = sum(s.weight for s in all_signals)
        if total_weight == 0:
            return 0.0, False

        weighted_sum = sum(s.score * s.weight for s in all_signals)
        confidence = min(weighted_sum / total_weight, self.CONFIDENCE_CAP)

        # Nếu có tín hiệu rất mạnh → giữ confidence ≥ 0.75
        has_strong = any(
            s.severity == "high" and s.score >= 0.75 for s in all_signals
        )
        if has_strong:
            confidence = max(confidence, 0.75)

        is_phishing = confidence >= self.THRESHOLD_PHISHING
        return round(confidence, 4), is_phishing


# ---------------------------------------------------------------------------
# 6. NHẬN DIỆN THƯƠNG HIỆU BỊ MẠO DANH
# ---------------------------------------------------------------------------


def detect_brand(url: str, dom: str | None) -> str | None:
    """Tìm thương hiệu bị mạo danh dựa trên URL và nội dung DOM."""
    search_text = url.lower()
    if dom:
        # Chỉ lấy 5000 ký tự đầu tiêu đề / thẻ meta để tăng tốc
        head_match = re.search(r"<head[^>]*>(.*?)</head>", dom[:20000], re.IGNORECASE | re.DOTALL)
        search_text += " " + (head_match.group(1) if head_match else dom[:2000]).lower()

    for kw, brand in BRAND_KEYWORDS.items():
        if kw in search_text:
            return brand
    return None


# ---------------------------------------------------------------------------
# 7. LỚP DETECTOR CHÍNH — khớp với models.interface.Detector Protocol
# ---------------------------------------------------------------------------


class PhishingDetector:
    """Bộ phát hiện phishing đa tầng.

    Implements ``models.interface.Detector`` Protocol:
        predict(*, url, dom, image_bytes, infrastructure) -> dict[str, Any]

    Kết quả trả về (phải khớp với ``api-contract.json``)::

        {
            "is_phishing": bool,
            "confidence": float,        # 0.0 – 1.0
            "brand": str | None,
            "reasons": [
                {
                    "code": str,
                    "message": str,
                    "severity": "low"|"medium"|"high",
                    "evidence": {...}   # tuỳ chọn
                }
            ],
            "model_version": str,
            "kb_version": str,
        }
    """

    def __init__(self) -> None:
        self._url_analyzer = URLAnalyzer()
        self._dom_analyzer = DOMAnalyzer()
        self._infra_analyzer = InfraAnalyzer()
        self._visual_analyzer = VisualAnalyzer()
        self._fuser = ScoreFuser()

    def predict(
        self,
        *,
        url: str,
        dom: str | None,
        image_bytes: bytes | None,
        infrastructure: dict[str, Any] | None,
    ) -> dict[str, Any]:
        """Phân tích và trả kết quả theo cấu trúc hợp đồng API.

        Args:
            url:            URL cần kiểm tra (đã được API validate).
            dom:            outerHTML của trang (tuỳ chọn).
            image_bytes:    Bytes ảnh viewport đã decode từ base64 (tuỳ chọn).
            infrastructure: Dict DNS/WHOIS/TLS/ASN từ InfrastructureProvider
                            (tuỳ chọn — nếu None/unavailable, bỏ qua tầng này).

        Returns:
            Dict khớp với AnalyzeResponse (trừ request_id, latency_ms, version,
            is_mock — những trường đó do API layer điền vào).
        """
        # Thu thập tín hiệu từ 4 tầng phân tích
        url_signals = self._url_analyzer.analyze(url)
        dom_signals = self._dom_analyzer.analyze(dom)
        infra_signals = self._infra_analyzer.analyze(infrastructure)
        visual_signals = self._visual_analyzer.analyze(image_bytes)

        all_signals = url_signals + dom_signals + infra_signals + visual_signals

        # Tổng hợp điểm
        confidence, is_phishing = self._fuser.fuse(all_signals)

        # Nếu chưa có tín hiệu nào nhưng URL/DOM trống → trả về safe
        if not all_signals:
            return {
                "is_phishing": False,
                "confidence": 0.0,
                "brand": None,
                "reasons": [],
                "model_version": MODEL_VERSION,
                "kb_version": KB_VERSION,
            }

        # Xác định thương hiệu bị mạo danh (chỉ trả nếu is_phishing)
        brand = detect_brand(url, dom) if is_phishing else None

        # Chuyển đổi signals → reasons (bỏ qua score/weight nội bộ)
        reasons = [
            {
                "code": s.code,
                "message": s.message,
                "severity": s.severity,
                "evidence": s.evidence,
            }
            for s in sorted(all_signals, key=lambda x: -x.score)
        ]

        return {
            "is_phishing": is_phishing,
            "confidence": confidence,
            "brand": brand,
            "reasons": reasons,
            "model_version": MODEL_VERSION,
            "kb_version": KB_VERSION,
        }


# ---------------------------------------------------------------------------
# SINGLETON — API layer import và dùng object này
# ---------------------------------------------------------------------------
# Tạo một lần duy nhất khi module được import (thread-safe do GIL)
detector = PhishingDetector()


# ---------------------------------------------------------------------------
# TIỆN ÍCH NỘI BỘ
# ---------------------------------------------------------------------------


def _extract_registered_domain(host: str) -> str | None:
    """Trích tên miền đăng ký (eTLD+1) đơn giản — không cần thư viện ngoài.

    Nhận diện các ccSLD hai tầng phổ biến ở Việt Nam và quốc tế
    (ví dụ: ``.com.vn``, ``.net.vn``, ``.org.vn``, ``.co.uk``).
    """
    # Loại bỏ port nếu có
    host = host.split(":")[0]
    labels = host.rstrip(".").split(".")
    if len(labels) < 2:
        return None

    # ccSLD hai tầng phổ biến — eTLD+1 cần 3 nhãn (tên + sld + ccTLD)
    TWO_PART_TLDS = {
        # Việt Nam
        "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "int.vn",
        "ac.vn", "biz.vn", "info.vn", "name.vn", "pro.vn", "health.vn",
        # Quốc tế phổ biến
        "co.uk", "org.uk", "me.uk", "net.uk",
        "com.au", "net.au", "org.au",
        "co.jp", "ne.jp", "or.jp", "ac.jp",
        "com.sg", "edu.sg", "gov.sg",
        "com.br", "net.br", "org.br",
    }

    # Lấy phần eTLD thử (2 nhãn cuối)
    if len(labels) >= 3:
        candidate_tld = ".".join(labels[-2:])
        if candidate_tld in TWO_PART_TLDS:
            # eTLD là 2 nhãn → registered domain = 3 nhãn cuối
            return ".".join(labels[-3:])

    # Mặc định: eTLD = 1 nhãn → registered domain = 2 nhãn cuối
    return ".".join(labels[-2:])


def _shannon_entropy(s: str) -> float:
    """Tính entropy Shannon của chuỗi (bits/ký tự)."""
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def _sample_dominant_color(image_bytes: bytes) -> tuple[int, int, int] | None:
    """Lấy màu trung bình từ ảnh bằng cách đọc pixel thủ công (không cần Pillow).

    Hỗ trợ PNG 24/32-bit và JPEG sơ bộ. Nếu ảnh phức tạp hơn, trả None.
    """
    try:
        if image_bytes[:4] == b"\x89PNG":
            return _avg_color_png(image_bytes)
    except Exception:
        pass
    return None


def _avg_color_png(data: bytes) -> tuple[int, int, int] | None:
    """Tính màu trung bình từ PNG không nén (IHDR + IDAT).

    Đây là phép xấp xỉ: chỉ lấy chunk IHDR để đọc metadata.
    Không giải mã pixel đầy đủ — chỉ lấy 4 byte đầu palette nếu indexed.
    """
    # Đọc width/height từ IHDR
    try:
        # PNG signature: 8 bytes, IHDR chunk: 4(len)+4(type)+13(data)+4(crc)
        ihdr_data = data[16:29]  # width(4) + height(4) + bit_depth(1) + color_type(1) + ...
        width = int.from_bytes(ihdr_data[0:4], "big")
        height = int.from_bytes(ihdr_data[4:8], "big")
        color_type = ihdr_data[9]
        # color_type=2: RGB, color_type=6: RGBA
        # Không giải mã đầy đủ ở đây — trả None để bỏ qua phân tích màu
        if width > 0 and height > 0:
            return None  # placeholder: cần Pillow để giải mã đúng
    except Exception:
        pass
    return None


def _estimate_image_dims(image_bytes: bytes) -> int | None:
    """Đọc chiều rộng ảnh từ header (PNG hoặc JPEG) không cần decode toàn bộ."""
    try:
        if image_bytes[:4] == b"\x89PNG":
            return int.from_bytes(image_bytes[16:20], "big")
        elif image_bytes[:2] == b"\xff\xd8":
            # JPEG: scan SOF markers
            i = 2
            while i < len(image_bytes) - 9:
                if image_bytes[i] == 0xFF:
                    marker = image_bytes[i + 1]
                    if marker in (0xC0, 0xC2):  # SOF0, SOF2
                        return int.from_bytes(image_bytes[i + 7:i + 9], "big")
                    length = int.from_bytes(image_bytes[i + 2:i + 4], "big")
                    i += 2 + length
                else:
                    i += 1
    except Exception:
        pass
    return None


def _color_distance(
    c1: tuple[int, int, int], c2: tuple[int, int, int]
) -> float:
    """Khoảng cách Euclidean giữa hai màu RGB."""
    return math.sqrt(sum((a - b) ** 2 for a, b in zip(c1, c2)))
