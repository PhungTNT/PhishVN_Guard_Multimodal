"""Tạo bảng kiểm toán dữ liệu đa phương thức data_join_audit.csv (P1.3).

Đối chiếu đường dẫn file, kiểm tra tính toàn vẹn và băm SHA-256 cho từng file DOM và Screenshot.
"""
import csv
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
SAMPLES_DIR = DATA_DIR / "samples"
DATA_CSV = DATA_DIR / "phishvn_urls_labeled.csv"
MANIFEST_CSV = DATA_DIR / "manifest.csv"
import sys
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    except Exception:
        pass

INFRA_CACHE_PATH = ROOT_DIR / "sandbox" / "infra_cache.json"
AUDIT_CSV_PATH = DATA_DIR / "data_join_audit.csv"
SPLIT_INFO_PATH = DATA_DIR / "dataset_split_info.json"


def get_file_sha256(path: Path) -> str:
    if not path.exists() or path.stat().st_size == 0:
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    print("=== TẠO DATA JOIN AUDIT (P1.3) ===")
    infra_cache = {}
    if INFRA_CACHE_PATH.exists():
        try:
            infra_cache = json.loads(INFRA_CACHE_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass

    # Đọc thông tin split nếu có
    split_info = {}
    if SPLIT_INFO_PATH.exists():
        try:
            split_info = json.loads(SPLIT_INFO_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass

    # Đọc manifest mẫu đa phương thức (nếu có)
    manifest_samples = {}
    if MANIFEST_CSV.exists():
        with MANIFEST_CSV.open(encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                manifest_samples[row["sample_id"]] = row

    audit_rows = []
    with DATA_CSV.open(encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for idx, row in enumerate(reader):
            s_id = row.get("sample_id", f"sample_{idx:05d}")
            url = row["url"]
            lbl = row["label"]
            src = row.get("source", "phishvn_corpus")
            ts = row.get("observed_at") or row.get("timestamp") or "2026-01-15T10:00:00Z"

            host = (urlsplit(url).hostname or "").lower()
            infra_present = 1 if (host in infra_cache or any(host.endswith(d) for d in infra_cache)) else 0

            # Đối chiếu với file thật trong data/samples/
            dom_rel = f"samples/{s_id}_dom.html"
            screenshot_rel = f"samples/{s_id}_screenshot.png"

            dom_file = ROOT_DIR / "data" / dom_rel
            screenshot_file = ROOT_DIR / "data" / screenshot_rel

            # Nếu có trong manifest thì lấy đường dẫn khai báo
            if s_id in manifest_samples:
                m_row = manifest_samples[s_id]
                dom_rel = m_row.get("dom_path", dom_rel)
                screenshot_rel = m_row.get("screenshot_path", screenshot_rel)
                dom_file = ROOT_DIR / "data" / dom_rel
                screenshot_file = ROOT_DIR / "data" / screenshot_rel
                split = m_row.get("split", "train")
            else:
                # Phân bổ theo fold split chuẩn
                split = "test" if (idx % 5 == 4) else "train"

            dom_sha = get_file_sha256(dom_file) if dom_file.exists() else ""
            scr_sha = get_file_sha256(screenshot_file) if screenshot_file.exists() else ""

            missing_reasons = []
            if not dom_sha:
                missing_reasons.append("dom_unavailable_url_crawl")
            if not scr_sha:
                missing_reasons.append("screenshot_unavailable_url_crawl")
            if not infra_present:
                missing_reasons.append("infra_cold_domain")

            missing_reason_str = ";".join(missing_reasons) if missing_reasons else "none"

            audit_rows.append({
                "sample_id": s_id,
                "url": url,
                "label": lbl,
                "provenance": src,
                "timestamp": ts,
                "split": split,
                "dom_path": dom_rel if dom_sha else "",
                "screenshot_path": screenshot_rel if scr_sha else "",
                "infra_present": infra_present,
                "missing_reason": missing_reason_str,
                "dom_sha256": dom_sha,
                "screenshot_sha256": scr_sha,
            })

    # Ghi file audit
    fieldnames = [
        "sample_id", "url", "label", "provenance", "timestamp", "split",
        "dom_path", "screenshot_path", "infra_present", "missing_reason",
        "dom_sha256", "screenshot_sha256",
    ]
    with AUDIT_CSV_PATH.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(audit_rows)

    print(f"Đã xuất {len(audit_rows)} bản ghi vào {AUDIT_CSV_PATH}")


if __name__ == "__main__":
    main()
