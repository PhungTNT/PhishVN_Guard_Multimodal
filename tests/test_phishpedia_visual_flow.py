"""Kiểm tra quy trình nhận diện thị giác Phishpedia (Task 2)."""
from __future__ import annotations

import io
from pathlib import Path

import pytest
from PIL import Image, ImageDraw

from models.branch_phishpedia import PhishpediaBranch

ROOT_DIR = Path(__file__).resolve().parent.parent
KB_LOGOS_DIR = ROOT_DIR / "models" / "kb_logos"


@pytest.fixture
def phishpedia_branch() -> PhishpediaBranch:
    return PhishpediaBranch()


def test_phishpedia_kb_loaded(phishpedia_branch: PhishpediaBranch):
    """Kiểm tra KB 100 thương hiệu và deep backbone được nạp thành công."""
    assert len(phishpedia_branch.brands) >= 100
    assert phishpedia_branch.kb_embeddings is not None
    assert phishpedia_branch.kb_embeddings.shape[0] >= 100
    assert phishpedia_branch.kb_embeddings.shape[1] == 256
    assert phishpedia_branch.deep_backbone is not None


def test_phishpedia_exact_logo_match(phishpedia_branch: PhishpediaBranch):
    """Kiểm tra so khớp logo gốc đạt similarity cao (> 0.85)."""
    vcb_logo_path = KB_LOGOS_DIR / "vietcombank.png"
    assert vcb_logo_path.exists()
    logo_bytes = vcb_logo_path.read_bytes()

    matched_brand, sim = phishpedia_branch.match_logo_image(logo_bytes)
    assert matched_brand is not None
    assert matched_brand["id"] == "vietcombank"
    assert sim >= 0.85, f"Similarity quá thấp: {sim}"


def test_phishpedia_screenshot_candidate_detection(phishpedia_branch: PhishpediaBranch):
    """Kiểm tra trích xuất vùng logo từ screenshot trang web (Header crop & candidate)."""
    vcb_logo = Image.open(KB_LOGOS_DIR / "vietcombank.png")
    
    # Tạo screenshot giả lập trình duyệt 800x600 có logo Vietcombank ở header
    screenshot = Image.new("RGB", (800, 600), color=(248, 249, 250))
    screenshot.paste(vcb_logo.resize((160, 60)), (30, 20))
    
    draw = ImageDraw.Draw(screenshot)
    draw.rectangle([200, 180, 600, 420], fill=(255, 255, 255), outline=(220, 220, 220))
    
    buf = io.BytesIO()
    screenshot.save(buf, format="PNG")
    screenshot_bytes = buf.getvalue()

    # Kiểm tra candidate proposals
    crops = phishpedia_branch._propose_logo_regions(screenshot)
    assert len(crops) >= 3, "Phải đề xuất ít nhất 3 vùng ứng viên"

    # Match từ screenshot
    matched_brand, sim = phishpedia_branch.match_logo_image(screenshot_bytes)
    assert matched_brand is not None
    assert matched_brand["id"] == "vietcombank"
    assert sim >= 0.70


def test_phishpedia_official_domain_verification(phishpedia_branch: PhishpediaBranch):
    """Kiểm tra đối chiếu tên miền chính thức: Trang thật vs Trang mạo danh."""
    vcb_logo_bytes = (KB_LOGOS_DIR / "vietcombank.png").read_bytes()

    # 1. Trang thật (Official Domain)
    res_official = phishpedia_branch.analyze(
        url="https://portal.vietcombank.com.vn/personal",
        dom="<html><body>Cổng thông tin Vietcombank</body></html>",
        image_bytes=vcb_logo_bytes,
    )
    assert res_official["is_official_domain"] is True
    assert res_official["is_impersonation"] is False
    assert res_official["p_visual"] <= 0.05
    assert res_official["detected_brand_id"] == "vietcombank"

    # 2. Trang mạo danh trên domain lừa đảo (Fake Domain)
    res_fake = phishpedia_branch.analyze(
        url="http://vietcombank-xacthuc-otp.xyz/login",
        dom="<html><body>Vui lòng đăng nhập tài khoản Vietcombank <input type='password'></body></html>",
        image_bytes=vcb_logo_bytes,
    )
    assert res_fake["is_official_domain"] is False
    assert res_fake["is_impersonation"] is True
    assert res_fake["p_visual"] >= 0.75
    assert res_fake["detected_brand_id"] == "vietcombank"
    assert any(r["code"] == "VISUAL_BRAND_IMPERSONATION" for r in res_fake["reasons"])


def test_phishpedia_missing_and_corrupt_image(phishpedia_branch: PhishpediaBranch):
    """Kiểm tra xử lý an toàn khi thiếu ảnh hoặc ảnh bị lỗi byte."""
    # 1. Không có ảnh
    res_no_img = phishpedia_branch.analyze(
        url="http://example.com",
        dom="<html><body>Test</body></html>",
        image_bytes=None,
    )
    assert "image" in res_no_img["missing_modalities"]
    assert res_no_img["visual_similarity"] == 0.0

    # 2. Ảnh rác / hỏng byte
    corrupt_bytes = b"not_an_image_random_corrupted_payload_1234567890" * 4
    res_corrupt = phishpedia_branch.analyze(
        url="http://example.com",
        dom="<html><body>Test</body></html>",
        image_bytes=corrupt_bytes,
    )
    assert "image" in res_corrupt["missing_modalities"]
    assert res_corrupt["visual_similarity"] == 0.0
