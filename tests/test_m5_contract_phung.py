"""Kiểm tra hợp đồng tích hợp M5 LOCAL của Phụng (Task 4)."""
from __future__ import annotations

from pathlib import Path

import pytest

from models.trained_pipeline import (
    ModelNotInstalledError,
    load_models,
    predict_multimodal,
)

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_m5_load_models_and_predict():
    """Kiểm tra nạp mô hình tách biệt và thực thi predict_multimodal()."""
    pipeline = load_models()
    assert pipeline is not None

    res = predict_multimodal(
        url="https://vietcombank.com.vn",
        dom="<html><body>Ngân hàng TMCP Ngoại thương Việt Nam</body></html>",
        image_bytes=b"",
        infrastructure={"source": "live", "whois": {"domain_age_days": 8000}},
    )

    # Kiểm tra các trường bắt buộc theo hợp đồng M5 LOCAL
    required_fields = [
        "is_phishing",
        "verdict",
        "confidence",
        "risk_score",
        "p_url",
        "p_visual",
        "p_text",
        "stacking_score",
        "reasons",
        "model_versions",
        "missing_modalities",
        "inference_ms",
        "latency_breakdown_ms",
    ]
    for field in required_fields:
        assert field in res, f"Thiếu trường bắt buộc trong output M5: {field}"

    assert isinstance(res["is_phishing"], bool)
    assert res["verdict"] in ("phishing", "legitimate", "suspicious")
    assert 0.0 <= res["confidence"] <= 1.0
    assert 0.0 <= res["risk_score"] <= 1.0
    assert 0.0 <= res["p_url"] <= 1.0
    assert res["inference_ms"] > 0.0
    assert isinstance(res["missing_modalities"], list)
    assert "image" in res["missing_modalities"]


def test_m5_contract_keyword_arguments():
    """Kiểm tra gọi hàm chuẩn keyword-only arguments cho Phụng."""
    # Gọi với tối thiểu chỉ url
    res = predict_multimodal(url="http://starpacintl.com")
    assert isinstance(res["is_phishing"], bool)
    assert "dom" in res["missing_modalities"]
    assert "image" in res["missing_modalities"]
    assert "infrastructure" in res["missing_modalities"]


def test_m5_model_not_installed_error():
    """Kiểm tra ném lỗi ModelNotInstalledError (mã MODEL_NOT_INSTALLED) khi thiếu thư mục weights."""
    fake_dir = ROOT_DIR / "non_existent_weights_dir_12345"
    with pytest.raises(ModelNotInstalledError) as exc_info:
        load_models(weights_dir=fake_dir)
    assert exc_info.value.code == "MODEL_NOT_INSTALLED"


def test_m5_oversized_payload_guards():
    """Kiểm tra bảo vệ cắt tỉa DOM > 2MB và bỏ qua ảnh > 10MB mà không bị sập."""
    oversized_dom = "<html><body>" + ("x" * 2_500_000) + "</body></html>"
    oversized_img = b"\x89PNG\r\n\x1a\n" + (b"\x00" * 10_500_000)

    res = predict_multimodal(
        url="http://test-guard.xyz",
        dom=oversized_dom,
        image_bytes=oversized_img,
    )
    assert "image_payload_too_large" in res["missing_modalities"]
    assert isinstance(res["is_phishing"], bool)
