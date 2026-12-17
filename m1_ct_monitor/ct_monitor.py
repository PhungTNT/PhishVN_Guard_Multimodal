"""
m1_ct_monitor/ct_monitor.py
Module M1: Certificate Transparency (CT) Monitor for 100 Vietnamese Brands (C1 / RQ1).

Capabilities:
  1. Loads 100 Vietnamese brands (official domains, related domains, keywords) from brands.yaml.
  2. CTBrandMatcher: matches certificate SANs / domains against VN brands (with punycode/IDN
     handling, official-domain allowlist exclusion, suspicious TLD & alert severity scoring).
  3. Blind-spot classifier: categorizes URLs into `http_only`, `shared_wildcard_hosting`,
     or `dedicated_https` (CT-observable).
  4. Passive `crt.sh` public CT log query helper (only invoked when explicitly requested).
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from urllib.parse import urlparse

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BRANDS_YAML = PROJECT_ROOT / "m2_viphish_mm_dataset" / "brands.yaml"

SHARED_WILDCARD_HOSTING_SUFFIXES = (
    ".pages.dev", ".workers.dev", ".vercel.app", ".netlify.app",
    ".github.io", ".gitbook.io", ".firebaseapp.com", ".web.app",
    ".weebly.com", ".blogspot.com", ".godaddysites.com", ".bolt.host",
    ".amplifyapp.com", ".appspot.com", ".azurewebsites.net",
    ".wixsite.com", ".wordpress.com", ".squarespace.com",
    ".glitch.me", ".herokuapp.com", ".onrender.com", ".fly.dev",
    ".000webhostapp.com", ".surge.sh", ".repl.co", ".replit.dev",
    ".myshopify.com", ".sites.google.com", ".docs.google.com",
    ".forms.gle", ".share.google", ".framer.website", ".carrd.co",
    ".webflow.io", ".notion.site", ".canva.site", ".bit.ly",
)

SUSPICIOUS_TLDS = (
    ".top", ".xyz", ".shop", ".cfd", ".click", ".live", ".ink", ".vip",
    ".cam", ".cc", ".buzz", ".icu", ".club", ".online", ".site", ".fun",
    ".help", ".work", ".loan", ".gq", ".tk", ".ml", ".ga", ".cf", ".me",
    ".info", ".pro", ".store", ".lat", ".rest",
)

# Short/ambiguous keywords that must match as whole label tokens (not substrings inside unrelated words)
STRICT_TOKEN_KEYWORDS = {"acb", "shb", "ocb", "vib", "msb", "hdb", "vcb", "tcb", "bidv", "mbb", "momo", "zalo", "tiki", "vnpt", "fpt", "evn"}


class CTBrandMatcher:
    def __init__(self, brands_yaml: Path | None = None):
        path = brands_yaml or DEFAULT_BRANDS_YAML
        self.brands: list[dict] = []
        self.official_domains: set[str] = set()
        self._load(path)

    def _load(self, path: Path) -> None:
        if not path.exists():
            raise FileNotFoundError(f"brands.yaml not found at {path}")
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        for item in raw:
            bid = (item.get("id") or "").strip().lower()
            if not bid:
                continue
            off = {
                d.lower().strip().lstrip("www.")
                for d in (item.get("official_domains") or []) + (item.get("related_domains") or [])
                if d
            }
            kws = [k.lower().strip() for k in (item.get("keywords") or []) if k and len(k.strip()) >= 3]
            if bid not in kws and len(bid) >= 3:
                kws.append(bid)
            self.official_domains.update(off)
            self.brands.append({
                "id": bid,
                "name": item.get("name", bid),
                "category": item.get("category", "other"),
                "official_domains": off,
                "keywords": kws,
            })

    @staticmethod
    def normalize_host(domain_or_url: str) -> str:
        s = (domain_or_url or "").strip().lower()
        if "://" in s:
            s = urlparse(s).hostname or ""
        s = s.strip(".").lstrip("*.")
        if s.startswith("xn--") or ".xn--" in s:
            try:
                s = s.encode("ascii").decode("idna")
            except Exception:
                pass
        return s

    @staticmethod
    def classify_ct_visibility(url: str) -> str:
        u = (url or "").strip().lower()
        parsed = urlparse(u if "://" in u else "https://" + u)
        host = (parsed.hostname or "").lower().strip(".")
        if u.startswith("http://"):
            return "http_only"
        if any(host == suf.lstrip(".") or host.endswith(suf) for suf in SHARED_WILDCARD_HOSTING_SUFFIXES):
            return "shared_wildcard_hosting"
        return "dedicated_https"

    def is_official_domain(self, host: str, brand_officials: set[str] | None = None) -> bool:
        pool = brand_officials if brand_officials is not None else self.official_domains
        h = host.lstrip("www.")
        return any(h == od or h.endswith("." + od) for od in pool)

    def match_domain(self, domain_or_url: str) -> dict:
        host = self.normalize_host(domain_or_url)
        if not host:
            return {"alert": False, "domain": host, "matched_brand": None, "severity": "NONE", "reason": "empty_host"}

        # Never alert on any official brand domain
        if self.is_official_domain(host):
            return {"alert": False, "domain": host, "matched_brand": None, "severity": "NONE", "reason": "official_brand_domain"}

        # Tokenize domain labels for strict short-keyword matching
        tokens = set(re.split(r"[.\-_]+", host))
        is_susp_tld = any(host.endswith(t) for t in SUSPICIOUS_TLDS)
        is_shared = any(host.endswith(s) for s in SHARED_WILDCARD_HOSTING_SUFFIXES)

        for b in self.brands:
            for kw in b["keywords"]:
                matched = False
                if kw in STRICT_TOKEN_KEYWORDS or len(kw) <= 4:
                    matched = kw in tokens
                else:
                    matched = kw in host
                if matched:
                    if self.is_official_domain(host, b["official_domains"]):
                        return {"alert": False, "domain": host, "matched_brand": b["id"], "severity": "NONE", "reason": "official_brand_domain"}
                    severity = "HIGH" if (is_susp_tld or is_shared or len(kw) >= 6) else "MEDIUM"
                    return {
                        "alert": True,
                        "domain": host,
                        "matched_brand": b["id"],
                        "brand_category": b["category"],
                        "matched_keyword": kw,
                        "severity": severity,
                        "suspicious_tld": is_susp_tld,
                        "shared_wildcard_hosting": is_shared,
                        "reason": f"brand_keyword_in_cert_domain:{b['id']}({kw})",
                    }

        return {"alert": False, "domain": host, "matched_brand": None, "severity": "NONE", "reason": "no_brand_match"}


def query_crtsh(keyword: str, timeout: float = 20.0, limit: int = 50) -> list[dict]:
    """Passive query to public crt.sh CT log JSON endpoint."""
    import httpx

    url = f"https://crt.sh/?q=%25{keyword}%25&output=json"
    with httpx.Client(timeout=timeout, headers={"User-Agent": "PhishVN-Guard-M1-CT/1.0"}) as client:
        resp = client.get(url)
        resp.raise_for_status()
        data = resp.json()
    return data[:limit] if isinstance(data, list) else []


def main() -> None:
    parser = argparse.ArgumentParser(description="PhishVN Guard M1: CT Monitor for 100 Vietnamese Brands")
    parser.add_argument("--test-domain", type=str, help="Test matching a single domain against 100 VN brands")
    parser.add_argument("--query-crtsh", type=str, help="Optionally query public crt.sh logs for a brand keyword")
    args = parser.parse_args()

    matcher = CTBrandMatcher()
    print(f"[INFO] Loaded M1 CTBrandMatcher with {len(matcher.brands)} Vietnamese brands ({len(matcher.official_domains)} official domains).")

    if args.test_domain:
        res = matcher.match_domain(args.test_domain)
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.query_crtsh:
        certs = query_crtsh(args.query_crtsh)
        alerts = [matcher.match_domain(c.get("common_name", "")) for c in certs]
        alerts = [a for a in alerts if a["alert"]]
        print(f"[INFO] crt.sh returned {len(certs)} certs -> {len(alerts)} brand-impersonation alerts.")
        for a in alerts[:10]:
            print(" ", a)


if __name__ == "__main__":
    main()
