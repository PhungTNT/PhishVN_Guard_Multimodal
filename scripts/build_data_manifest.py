"""Tạo bộ manifest mẫu đa phương thức chuẩn M2/M3/M4 và chạy kiểm tra tính hợp lệ.

Tác giả: Văn Thịnh (M2) & Thùy Linh (M3) & Gia Bảo (M4).
"""
import csv
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
SAMPLES_DIR = DATA_DIR / "samples"
SAMPLES_DIR.mkdir(parents=True, exist_ok=True)

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass


def build_manifest():
    print("=== TẠO DATA MANIFEST ĐA PHƯƠNG THỨC M2 -> M3 -> M4 ===")

    # 1. Tạo các file DOM HTML và Screenshot mẫu thực tế dưới data/samples/
    sample_records = [
        # --- TRAIN SPLIT ---
        {
            "sample_id": "viphish_tr_001",
            "url": "https://www.vietcombank.com.vn/personal",
            "label": "legitimate",
            "split": "train",
            "host": "vietcombank.com.vn",
            "dom": "<html><title>Vietcombank</title><body>Ngân hàng Ngoại thương Việt Nam</body></html>",
            "observed_at": "2026-01-10T08:00:00Z",
        },
        {
            "sample_id": "viphish_tr_002",
            "url": "http://vietcombank-digibank-login.xyz/auth",
            "label": "phishing",
            "split": "train",
            "host": "vietcombank-digibank-login.xyz",
            "dom": "<html><title>Vietcombank</title><body>Nhập mã OTP để mở khóa tài khoản</body></html>",
            "observed_at": "2026-01-11T09:30:00Z",
        },
        {
            "sample_id": "viphish_tr_003",
            "url": "https://techcombank.com.vn/home",
            "label": "legitimate",
            "split": "train",
            "host": "techcombank.com.vn",
            "dom": "<html><title>Techcombank</title><body>Ngân hàng Kỹ thương Việt Nam</body></html>",
            "observed_at": "2026-01-12T10:15:00Z",
        },
        {
            "sample_id": "viphish_tr_004",
            "url": "http://techcombank-smart-otp.top/xacnhan",
            "label": "phishing",
            "split": "train",
            "host": "techcombank-smart-otp.top",
            "dom": "<html><title>Techcombank Mobile</title><body>Xác nhận mã PIN smart OTP</body></html>",
            "observed_at": "2026-01-13T11:45:00Z",
        },

        # --- VAL SPLIT ---
        {
            "sample_id": "viphish_val_001",
            "url": "https://dichvucong.gov.vn/p/home",
            "label": "legitimate",
            "split": "val",
            "host": "dichvucong.gov.vn",
            "dom": "<html><title>Cổng Dịch vụ công Quốc gia</title><body>Hệ thống phục vụ người dân</body></html>",
            "observed_at": "2026-01-20T14:20:00Z",
        },
        {
            "sample_id": "viphish_val_002",
            "url": "http://dichvucong-vneid-capnhat.online/install",
            "label": "phishing",
            "split": "val",
            "host": "dichvucong-vneid-capnhat.online",
            "dom": "<html><title>Dịch vụ công</title><body>Tải APK VNeID cập nhật định danh điện tử</body></html>",
            "observed_at": "2026-01-21T15:00:00Z",
        },

        # --- TEST SPLIT ---
        {
            "sample_id": "viphish_te_001",
            "url": "https://momo.vn/chuyen-tien",
            "label": "legitimate",
            "split": "test",
            "host": "momo.vn",
            "dom": "<html><title>MoMo</title><body>Ví điện tử thanh toán an toàn</body></html>",
            "observed_at": "2026-02-01T09:00:00Z",
        },
        {
            "sample_id": "viphish_te_002",
            "url": "http://nhanthuong-trian-momo.cfd/qua-tang",
            "label": "phishing",
            "split": "test",
            "host": "nhanthuong-trian-momo.cfd",
            "dom": "<html><title>MoMo Tri An</title><body>Chuyển khoản VietQR nhận thưởng ngay</body></html>",
            "observed_at": "2026-02-02T10:30:00Z",
        },
        {
            "sample_id": "viphish_te_003",
            "url": "http://thuedientu-gdt-hoanthue.club/app",
            "label": "phishing",
            "split": "test",
            "host": "thuedientu-gdt-hoanthue.club",
            "dom": "<html><title>Tổng cục Thuế</title><body>Nhận hoàn thuế 5 triệu, tải file APK</body></html>",
            "observed_at": "2026-02-03T11:15:00Z",
        },
    ]

    manifest_rows = []

    # Một ảnh PNG 1x1 pixel tối thiểu hợp lệ để làm screenshot placeholder
    MINIMAL_PNG = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15c4"
        b"\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
    )

    for rec in sample_records:
        sid = rec["sample_id"]
        dom_rel = f"samples/{sid}_dom.html"
        img_rel = f"samples/{sid}_screenshot.png"

        # Ghi file thật vào disk
        (DATA_DIR / dom_rel).write_text(rec["dom"], encoding="utf-8")
        (DATA_DIR / img_rel).write_bytes(MINIMAL_PNG)

        manifest_rows.append({
            "sample_id": sid,
            "url": rec["url"],
            "label": rec["label"],
            "split": rec["split"],
            "dom_path": dom_rel,
            "screenshot_path": img_rel,
            "observed_at": rec["observed_at"],
        })

    manifest_csv = DATA_DIR / "manifest.csv"
    with manifest_csv.open("w", newline="", encoding="utf-8") as f:
        fieldnames = ["sample_id", "url", "label", "split", "dom_path", "screenshot_path", "observed_at"]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(manifest_rows)

    print(f"[OK] Đã tạo manifest CSV: {manifest_csv} ({len(manifest_rows)} mẫu)")

    # 2. Chạy kiểm tra bằng integration/validate_dataset.py
    out_json = ROOT_DIR / "evaluation" / "dataset_validation.json"
    cmd = [
        sys.executable,
        "-m",
        "integration.validate_dataset",
        "--manifest",
        str(manifest_csv),
        "--data-root",
        str(DATA_DIR),
        "--out",
        str(out_json),
    ]
    print(f"▶ Đang chạy kiểm toán: {' '.join(cmd)}")
    res = subprocess.run(cmd, cwd=str(ROOT_DIR))
    if res.returncode == 0:
        print(f"🎉 KIỂM TOÁN MANIFEST ĐA PHƯƠNG THỨC THÀNH CÔNG (100% PASS)!")
        print(f"File chứng nhận: {out_json}")
    else:
        print(f"❌ Kiểm toán thất bại với mã lỗi {res.returncode}")
        sys.exit(res.returncode)


if __name__ == "__main__":
    build_manifest()
