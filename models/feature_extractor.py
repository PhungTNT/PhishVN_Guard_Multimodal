"""Feature Extractor kết hợp URL Lexical + Hạ tầng mạng M3 theo schema Thùy Linh.

Đặc trưng đầu ra được dùng cho Baseline URL/LightGBM và hỗ trợ Stacking.
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from models.detector import _extract_registered_domain, _shannon_entropy, SUSPICIOUS_TLDS, HOMOGLYPH_PATTERN


def _load_default_brand_keywords() -> set[str]:
    """Nạp danh sách từ khóa 100 thương hiệu VN từ KB để tính has_brand_in_subdomain/path."""
    root = Path(__file__).resolve().parent.parent
    candidates = [
        root / "data" / "raw" / "kb_targets.json",
        root / "LINH_TO_BAO_M3_REBUILT_NEW" / "data" / "raw" / "kb_targets.json",
        Path(__file__).resolve().parent / "vn_brands_kb.json",
    ]
    keywords: set[str] = set()
    for p in candidates:
        if p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8-sig"))
                items = data.get("targets") or data.get("brands") or (data if isinstance(data, list) else [])
                for item in items:
                    if isinstance(item, dict):
                        for field in ("brand", "brand_name", "name"):
                            val = str(item.get(field) or "").strip().lower()
                            if len(val) >= 3 and " " not in val:
                                keywords.add(val)
                        for field in ("keywords", "aliases"):
                            for kw in item.get(field) or []:
                                val = str(kw).strip().lower()
                                if len(val) >= 3 and " " not in val:
                                    keywords.add(val)
                if keywords:
                    break
            except Exception:
                continue
    return keywords

CHEAP_REGISTRARS = frozenset({
    "namecheap", "godaddy", "namesilo", "name.com", "dynadot",
    "epik", "porkbun", "spaceship", "hostinger", "tucows",
})

FREE_SSL_ISSUERS = frozenset({
    "let's encrypt", "letsencrypt", "cpanel", "zerossl", "cloud flare",
    "cloudflare", "r3", "e1", "sectigo free",
})

RISKY_AS_ORGS = frozenset({
    "cloudflare", "fastly", "ovh", "hetzner", "digitalocean",
    "linode", "vultr", "choopa", "m247", "hostinger", "contabo",
})

SENSITIVE_WORDS = frozenset({
    "login", "signin", "verify", "verification", "account", "secure",
    "security", "banking", "ebank", "otp", "xacthuc", "capnhat",
    "vneid", "dichvucong", "dvc", "sinh-trac-hoc", "sinhtrachoc",
    "hoanthue", "phatnguoi", "xacminh", "khoataikhoan", "khuyenmai",
    "quatang", "nhanthuong", "tri-an", "cskh", "hotro",
})

FEATURE_NAMES = [
    # URL Lexical features
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_digits_host",
    "num_subdomains",
    "has_ip_host",
    "is_suspicious_tld",
    "shannon_entropy",
    "has_homoglyph",
    "has_brand_in_subdomain",
    "has_brand_in_path",
    "num_sensitive_words",
    # Infrastructure features (Schema Thùy Linh)
    "has_infra",
    "domain_age_days",
    "is_domain_under_7d",
    "is_domain_under_30d",
    "is_domain_under_90d",
    "dns_ttl",
    "is_low_ttl",
    "missing_ns",
    "cert_age_days",
    "is_new_cert",
    "is_cheap_registrar",
    "is_risky_asn",
    "is_free_ssl",
]

_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_TRACKING_PARAM_PREFIXES = ("gidzl", "utm_", "fbclid", "gclid", "zarsrc", "_ga", "_gl", "mc_cid", "mc_eid")


def _strip_tracking_query(query: str) -> str:
    if not query:
        return ""
    kept = []
    for part in query.split("&"):
        k = part.split("=", 1)[0].lower()
        if not k or any(k == p or k.startswith(p) for p in _TRACKING_PARAM_PREFIXES):
            continue
        kept.append(part)
    return "&".join(kept)


class URLFeatureExtractor:
    """Trích xuất vector đặc trưng số từ URL và dict hạ tầng mạng."""

    def __init__(self, brand_keywords: set[str] | None = None) -> None:
        self.brand_keywords = brand_keywords if brand_keywords is not None else _load_default_brand_keywords()

    def extract_features(
        self,
        url: str,
        infrastructure: dict[str, Any] | None = None,
    ) -> dict[str, float]:
        """Trích xuất dict đặc trưng theo FEATURE_NAMES."""
        feats: dict[str, float] = {k: 0.0 for k in FEATURE_NAMES}

        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            path = parts.path or ""
            query = _strip_tracking_query(parts.query or "")
        except Exception:
            host = ""
            path = ""
            query = ""

        # --- 1. URL Lexical Features ---
        clean_url_len = len(f"{parts.scheme}://{host}{path}" if host else url) + (len(query) + 1 if query else 0)
        feats["url_length"] = float(clean_url_len)
        feats["host_length"] = float(len(host))
        feats["path_length"] = float(len(path))
        feats["query_length"] = float(len(query))
        feats["num_dots"] = float(host.count("."))
        feats["num_hyphens"] = float(host.count("-"))
        feats["num_underscores"] = float(host.count("_"))
        feats["num_slashes"] = float(path.count("/"))
        feats["num_digits_host"] = float(sum(c.isdigit() for c in host))

        # Check IP host
        if _IP_RE.match(host):
            feats["has_ip_host"] = 1.0

        # Subdomains
        reg_domain = _extract_registered_domain(host) or host
        if reg_domain and host.endswith(reg_domain):
            subdomain_part = host[:-len(reg_domain)].rstrip(".")
            sub_count = len([s for s in subdomain_part.split(".") if s])
            feats["num_subdomains"] = float(sub_count)
        else:
            feats["num_subdomains"] = float(max(0, host.count(".") - 1))

        # Suspicious TLD
        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            feats["is_suspicious_tld"] = 1.0

        # Shannon Entropy
        feats["shannon_entropy"] = float(round(_shannon_entropy(url), 4))

        # Homoglyphs
        if HOMOGLYPH_PATTERN.search(host):
            feats["has_homoglyph"] = 1.0

        # Brand keywords in subdomain / path (chỉ tính khi khác thương hiệu gốc và khớp ranh giới cho từ viết tắt ngắn)
        if self.brand_keywords:
            path_query_lower = f"{path.lower()} {query.lower()}"
            for kw in self.brand_keywords:
                if not reg_domain or kw in reg_domain:
                    continue
                if len(kw) <= 3:
                    kw_re = re.compile(r'(?<![a-z0-9])' + re.escape(kw) + r'(?![a-z0-9])')
                    if kw_re.search(host):
                        feats["has_brand_in_subdomain"] = 1.0
                    if kw_re.search(path_query_lower):
                        feats["has_brand_in_path"] = 1.0
                else:
                    if kw in host:
                        feats["has_brand_in_subdomain"] = 1.0
                    if kw in path_query_lower:
                        feats["has_brand_in_path"] = 1.0

        # Sensitive words
        lower_url = url.lower()
        feats["num_sensitive_words"] = float(
            sum(1 for w in SENSITIVE_WORDS if w in lower_url)
        )

        # --- 2. Infrastructure Features (Schema Thùy Linh) ---
        if infrastructure and infrastructure.get("source") != "unavailable":
            feats["has_infra"] = 1.0

            whois = infrastructure.get("whois") or {}
            age = whois.get("domain_age_days")
            if age is not None:
                feats["domain_age_days"] = float(max(0, age))
                if age < 7:
                    feats["is_domain_under_7d"] = 1.0
                if age < 30:
                    feats["is_domain_under_30d"] = 1.0
                if age < 90:
                    feats["is_domain_under_90d"] = 1.0
            else:
                feats["domain_age_days"] = -1.0

            dns = infrastructure.get("dns") or {}
            ttl = dns.get("ttl")
            if ttl is not None:
                feats["dns_ttl"] = float(ttl)
                if ttl < 300:
                    feats["is_low_ttl"] = 1.0
            else:
                feats["dns_ttl"] = -1.0

            ns_records = dns.get("ns")
            has_ips = bool(dns.get("a") or dns.get("aaaa"))
            if ns_records is not None and isinstance(ns_records, list) and len(ns_records) == 0 and has_ips:
                feats["missing_ns"] = 1.0

            tls = infrastructure.get("tls") or {}
            cert_age = tls.get("cert_age_days")
            if cert_age is not None:
                feats["cert_age_days"] = float(max(0, cert_age))
                if cert_age < 7:
                    feats["is_new_cert"] = 1.0
            else:
                feats["cert_age_days"] = -1.0

            registrar = (whois.get("registrar") or "").lower()
            if any(cr in registrar for cr in CHEAP_REGISTRARS):
                feats["is_cheap_registrar"] = 1.0

            network = infrastructure.get("network") or {}
            as_org = (network.get("as_org") or "").lower()
            if any(ro in as_org for ro in RISKY_AS_ORGS):
                feats["is_risky_asn"] = 1.0

            issuer = (tls.get("issuer") or "").lower()
            if any(fi in issuer for fi in FREE_SSL_ISSUERS):
                feats["is_free_ssl"] = 1.0
        else:
            feats["has_infra"] = 0.0
            feats["domain_age_days"] = -1.0
            feats["dns_ttl"] = -1.0
            feats["cert_age_days"] = -1.0

        return feats

    def to_vector(self, feats: dict[str, float]) -> list[float]:
        """Chuyển feature dict thành vector float theo đúng thứ tự FEATURE_NAMES."""
        return [feats.get(name, 0.0) for name in FEATURE_NAMES]

    def extract_feature_vector(
        self,
        url: str,
        infrastructure: dict[str, Any] | None = None,
    ) -> list[float]:
        """Trích xuất trực tiếp vector 30 đặc trưng số từ URL và hạ tầng."""
        return self.to_vector(self.extract_features(url, infrastructure))
