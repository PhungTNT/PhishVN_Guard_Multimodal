import json
import sys
from pathlib import Path
from security.domain_info import lookup
from security.html_analyzer import analyze_file


def build_security_features(sample_id: str, url: str, dom_path: str | Path) -> dict:
    dns_info = lookup(url)
    html_info = analyze_file(dom_path)

    return {
        "sample_id": sample_id,
        "domain_age_days": dns_info.get("domain_age_days"),
        "registrar": dns_info.get("registrar"),
        "asn": dns_info.get("asn"),
        "ca_name": dns_info.get("ca_name"),
        "form_count": html_info.get("form_count", 0),
        "has_password": html_info.get("has_password", False),
        "has_otp_or_cccd": html_info.get("has_otp_or_cccd", False),
        "has_chat_link": html_info.get("has_chat_link", False),
        "has_apk_link": html_info.get("has_apk_link", False),
    }


if __name__ == "__main__":
    sample_id = sys.argv[1] if len(sys.argv) > 1 else "internal_test_01"
    url = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8000/index.html"
    dom_path = sys.argv[3] if len(sys.argv) > 3 else "data/fixtures/internal_test_01.html"

    record = build_security_features(sample_id, url, dom_path)
    out_dir = Path("data/processed")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "security_features.jsonl"

    with open(out_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")

    print(json.dumps(record, ensure_ascii=False, indent=2))