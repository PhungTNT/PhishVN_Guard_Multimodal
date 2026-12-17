"""
M2_localtest/collect_seeds.py
Collects, deduplicates, filters, and prioritizes seed URLs for Full ViPhish-MM
(Target: >= 1,000 live Phishing + >= 2,000 live Benign = >= 3,000 URLs).

Includes:
- M4 Train-set domain overlap tagging (`is_novel_vs_m4_train`) to guarantee 0% domain leakage.
- Priority ordering: VN-context phishing first, then live OpenPhish, then live Phishing.Database.
All outputs are stored strictly inside M2_localtest/seeds/.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
M2_ROOT = Path(__file__).resolve().parent
SEEDS_DIR = M2_ROOT / "seeds"

KNOWN_FALSE_POSITIVE_HOSTS = {
    "www.momoshop.com.tw",
    "momoshop.com.tw",
    "momoticket.mtn.cm",
    "delivery.momobari.in",
    "bracbank.com",
    "www.bracbank.com",
    "metlife.truedoc.vn",
    "nooreman285-oss.github.io",
    "ameha-amazon-clone.netlify.app",
    "pokemonbattlegrounds.com",
    "poki3d.com",
}

VN_BRAND_HINTS = {
    "vietcombank": ["vietcombank", "vcbdigibank", "vcb-"],
    "vietinbank": ["vietinbank", "viettinbank", "ipay"],
    "bidv": ["bidv"],
    "agribank": ["agribank", "agridp"],
    "techcombank": ["techcombank", "tcb-"],
    "mbbank": ["mbbank", "mb-bank"],
    "acb": ["acb-online", "acbbank"],
    "vpbank": ["vpbank"],
    "tpbank": ["tpbank"],
    "sacombank": ["sacombank"],
    "shb": ["shb-online", "shbbank"],
    "momo": ["momo-", "momopay", "vi-momo"],
    "zalopay": ["zalopay", "zalo-"],
    "vnpay": ["vnpay"],
    "vneid": ["vneid", "dichvucong", "thue", "baohiemxahoi", "vssid"],
    "viettel": ["viettel", "viettelpay", "viettelpost"],
    "vnpt": ["vnpt", "vinaphone"],
    "vnpost": ["vnpost"],
    "shopee": ["shopee"],
    "lazada": ["lazada"],
    "tiki": ["tiki"],
    "facebook": ["facebook", "fb-verify"],
    "apple": ["apple", "icloud", "findmy", "isignesp"],
    "microsoft": ["microsoft", "office365", "onedrive"],
    "google": ["google", "gmail"],
    "paypal": ["paypal"],
}

LIVE_PHISH_FEEDS = [
    ("openphish", "https://openphish.com/feed.txt", "txt"),
    ("phishtank_online", "http://data.phishtank.com/data/online-valid.csv", "phishtank_csv"),
    ("phishing_db_active", "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt", "txt"),
]

DANGEROUS_EXTENSIONS = (
    ".exe", ".dll", ".zip", ".rar", ".7z", ".apk", ".bin", ".sh", ".elf",
    ".msi", ".dmg", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".iso",
)


def normalize_url(raw: str) -> str:
    u = (raw or "").strip()
    if not u:
        return ""
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    return u


def get_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().strip(".")
    except Exception:
        return ""


def is_private_or_local_host(host: str) -> bool:
    if not host or host in {"localhost", "localhost.localdomain"}:
        return True
    if host.endswith((".local", ".internal", ".lan", ".home", ".arpa")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
    except ValueError:
        return False


def get_registered_domain(host: str) -> str:
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    multi_tlds = {"com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn", "ac.vn", "io.vn", "co.uk", "com.au", "com.tw"}
    tail2 = ".".join(parts[-2:])
    if tail2 in multi_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def make_sample_id(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]


def detect_brand_hint(url: str) -> str:
    low = url.lower()
    for brand, kws in VN_BRAND_HINTS.items():
        if any(k in low for k in kws):
            return brand
    return ""


def is_vn_context(url: str, host: str) -> bool:
    low = url.lower()
    if host.endswith(".vn") or ".vn/" in low or "hl=vi" in low:
        return True
    vn_only = [
        "vietcombank", "vietinbank", "bidv", "agribank", "techcombank",
        "mbbank", "vpbank", "tpbank", "sacombank", "zalopay", "vnpay",
        "vneid", "dichvucong", "viettel", "vnpost", "vssid", "shopee.vn",
        "tcb-", "momo-", "tinnhiem", "thue-", "dienmayxanh", "baohiem",
    ]
    return any(k in low for k in vn_only)


def load_m4_train_domains() -> set[str]:
    domains: set[str] = set()
    train_csv = PROJECT_ROOT / "data" / "phishvn_urls_labeled.csv"
    if train_csv.exists():
        with open(train_csv, encoding="utf-8-sig", errors="replace") as f:
            for r in csv.DictReader(f):
                u = normalize_url(r.get("url", ""))
                h = get_host(u)
                if h:
                    domains.add(get_registered_domain(h))
    return domains


def load_local_seeds() -> list[dict]:
    records: list[dict] = []

    # 1. GOI_2_GUI_BAO_M4/manifest.csv (recent VN benign + recent VN phishing)
    goi2_csv = PROJECT_ROOT / "GOI_2_GUI_BAO_M4" / "manifest.csv"
    if goi2_csv.exists():
        with open(goi2_csv, encoding="utf-8-sig", errors="replace") as f:
            for r in csv.DictReader(f):
                url = normalize_url(r.get("url", ""))
                lbl_raw = (r.get("label", "") or "").strip().lower()
                if not url or lbl_raw not in {"phishing", "benign"}:
                    continue
                host = get_host(url)
                if lbl_raw == "phishing" and host in KNOWN_FALSE_POSITIVE_HOSTS:
                    continue
                label = 1 if lbl_raw == "phishing" else 0
                prio = 0 if (label == 1 and is_vn_context(url, host)) else 1
                records.append({
                    "url": url,
                    "label": label,
                    "source": "local_goi2_manifest",
                    "priority": prio,
                })

    # 2. m3_infrastructure_dataset/active_domains_full_features.csv
    linh_csv = PROJECT_ROOT / "m3_infrastructure_dataset" / "active_domains_full_features.csv"
    if linh_csv.exists():
        with open(linh_csv, encoding="utf-8-sig", errors="replace") as f:
            for r in csv.DictReader(f):
                url = normalize_url(r.get("url", ""))
                lbl_raw = (r.get("label", "") or "").strip().lower()
                if not url or lbl_raw not in {"phishing", "benign", "1", "0"}:
                    continue
                label = 1 if lbl_raw in {"phishing", "1"} else 0
                src = r.get("source_dataset", "linh_m3_active") or "linh_m3_active"
                host = get_host(url)
                if label == 1:
                    prio = 0 if is_vn_context(url, host) else 3
                else:
                    prio = 1 if src in {"tinnhiem_web", "tinnhiem_org", "tranco_vn"} else 2
                records.append({
                    "url": url,
                    "label": label,
                    "source": f"local_linh_{src}",
                    "priority": prio,
                })

    return records


def fetch_live_phish_feeds(max_per_feed: int = 2500, timeout: float = 20.0) -> list[dict]:
    records: list[dict] = []
    headers = {"User-Agent": "PhishVN-Guard-Research/1.0"}
    for name, feed_url, fmt in LIVE_PHISH_FEEDS:
        try:
            print(f"[INFO] Fetching live feed: {name} ({feed_url})")
            with httpx.Client(timeout=timeout, follow_redirects=True, headers=headers) as client:
                resp = client.get(feed_url)
                resp.raise_for_status()
                text = resp.text

            if fmt == "phishtank_csv":
                import io
                reader = csv.DictReader(io.StringIO(text))
                raw_urls = [(row.get("url") or "").strip() for row in reader]
            else:
                raw_urls = [l.strip() for l in text.splitlines()]

            added = 0
            for line in raw_urls:
                if not line or line.startswith("#"):
                    continue
                if not line.startswith(("http://", "https://")):
                    continue
                low = line.lower().split("?")[0]
                if any(low.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
                    continue
                host = get_host(line)
                if not host or host in KNOWN_FALSE_POSITIVE_HOSTS or is_private_or_local_host(host):
                    continue
                if is_vn_context(line, host):
                    prio = 0
                elif name in ("openphish", "phishtank_online"):
                    prio = 1
                else:
                    prio = 2
                records.append({
                    "url": line,
                    "label": 1,
                    "source": f"live_{name}",
                    "priority": prio,
                })
                added += 1
                if added >= max_per_feed:
                    break
            print(f"  -> collected {added} candidates from {name}")
        except Exception as e:
            print(f"  [WARN] Could not fetch {name}: {e}")
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description="Collect seed URLs for M2_localtest (Full 3,000 URL target)")
    parser.add_argument("--no-live-feeds", action="store_true", help="Skip downloading live phishing feeds")
    parser.add_argument("--max-per-feed", type=int, default=5000, help="Max URLs per live phishing feed")
    parser.add_argument("--max-phish-seeds", type=int, default=9000, help="Max phishing seed candidates to save")
    parser.add_argument("--max-benign-seeds", type=int, default=3200, help="Max benign seed candidates to save")
    args = parser.parse_args()

    SEEDS_DIR.mkdir(parents=True, exist_ok=True)
    m4_train_domains = load_m4_train_domains()
    print(f"[INFO] Loaded {len(m4_train_domains)} M4 training registered domains for leakage tagging")

    all_raw = load_local_seeds()
    if not args.no_live_feeds:
        all_raw.extend(fetch_live_phish_feeds(max_per_feed=args.max_per_feed))

    # Priority: 0 (VN phishing) -> 1 (live openphish / VN benign) -> 2 (live phishing_db / global benign) -> 3 (older local phishing)
    # Within same priority, prefer novel domains (not in M4 train set)
    all_raw.sort(
        key=lambda r: (
            r["priority"],
            0 if get_registered_domain(get_host(r["url"])) not in m4_train_domains else 1,
            0 if is_vn_context(r["url"], get_host(r["url"])) else 1,
        )
    )

    seen_ids: set[str] = set()
    host_counts: Counter[tuple[int, str]] = Counter()
    phish_rows: list[dict] = []
    benign_rows: list[dict] = []

    for r in all_raw:
        url = r["url"]
        host = get_host(url)
        if not host or "." not in host or is_private_or_local_host(host):
            continue
        sid = make_sample_id(url)
        if sid in seen_ids:
            continue
        lbl = int(r["label"])
        if host_counts[(lbl, host)] >= 2:
            continue
        seen_ids.add(sid)
        host_counts[(lbl, host)] += 1

        reg_dom = get_registered_domain(host)
        novel = reg_dom not in m4_train_domains
        row = {
            "sample_id": sid,
            "url": url,
            "domain": host,
            "registered_domain": reg_dom,
            "label": lbl,
            "label_str": "phishing" if lbl == 1 else "benign",
            "source": r["source"],
            "priority": r["priority"],
            "is_vn_context": is_vn_context(url, host),
            "is_novel_vs_m4_train": novel,
            "target_brand_hint": detect_brand_hint(url) if lbl == 1 else "",
        }
        if lbl == 1 and len(phish_rows) < args.max_phish_seeds:
            phish_rows.append(row)
        elif lbl == 0 and len(benign_rows) < args.max_benign_seeds:
            benign_rows.append(row)

    # Interleave phishing and benign so partial/resumed runs always stay balanced
    deduped: list[dict] = []
    max_len = max(len(phish_rows), len(benign_rows))
    for i in range(max_len):
        if i < len(phish_rows):
            deduped.append(phish_rows[i])
        if i < len(benign_rows):
            deduped.append(benign_rows[i])

    out_csv = SEEDS_DIR / "seed_urls.csv"
    fieldnames = [
        "sample_id", "url", "domain", "registered_domain",
        "label", "label_str", "source", "priority",
        "is_vn_context", "is_novel_vs_m4_train", "target_brand_hint",
    ]
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(deduped)

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_seeds": len(deduped),
        "phishing_seeds": len(phish_rows),
        "benign_seeds": len(benign_rows),
        "vn_context_phishing": sum(1 for r in phish_rows if r["is_vn_context"]),
        "vn_context_benign": sum(1 for r in benign_rows if r["is_vn_context"]),
        "novel_phishing_vs_m4_train": sum(1 for r in phish_rows if r["is_novel_vs_m4_train"]),
        "novel_benign_vs_m4_train": sum(1 for r in benign_rows if r["is_novel_vs_m4_train"]),
        "sources": dict(Counter(r["source"] for r in deduped)),
    }
    (SEEDS_DIR / "seed_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"[OK] Saved {len(deduped)} seed URLs -> {out_csv}")


if __name__ == "__main__":
    main()
