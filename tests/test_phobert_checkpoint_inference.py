"""Kiểm tra đơn vị checkpoint PhoBERT thật (Task 1)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
import torch
from pyvi import ViTokenizer
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from models.branch_phobert import PhoBERTBranch

ROOT_DIR = Path(__file__).resolve().parent.parent
PHOBERT_WEIGHTS_DIR = ROOT_DIR / "models" / "weights" / "phobert_weights"
TOKENIZER_DIR = ROOT_DIR / "models" / "weights" / "phobert_tokenizer"
VERIF_JSON = ROOT_DIR / "evaluation" / "results" / "phobert_checkpoint_verification.json"


def test_phobert_checkpoint_files_exist():
    """Kiểm tra sự tồn tại của file weights thật và config."""
    safetensors = PHOBERT_WEIGHTS_DIR / "model.safetensors"
    config = PHOBERT_WEIGHTS_DIR / "config.json"
    vocab = TOKENIZER_DIR / "vocab.txt"
    bpe = TOKENIZER_DIR / "bpe.codes"

    assert safetensors.exists(), "Thiếu file model.safetensors"
    assert config.exists(), "Thiếu file config.json"
    assert vocab.exists(), "Thiếu file vocab.txt"
    assert bpe.exists(), "Thiếu file bpe.codes"

    # Trọng số transformer base phải lớn hơn 400MB
    size_mb = safetensors.stat().st_size / (1024 * 1024)
    assert size_mb > 400.0, f"Kích thước model.safetensors bất thường: {size_mb:.2f} MB"


def test_phobert_direct_transformer_forward():
    """Nạp trực tiếp AutoModelForSequenceClassification và chạy forward pass."""
    tokenizer = AutoTokenizer.from_pretrained(str(TOKENIZER_DIR), use_fast=False)
    model = AutoModelForSequenceClassification.from_pretrained(str(PHOBERT_WEIGHTS_DIR))
    model.eval()

    test_text = "Cảnh báo tài khoản Vietcombank của bạn bị khóa, vui lòng nhập mã OTP"
    seg = ViTokenizer.tokenize(test_text)
    inputs = tokenizer(seg, return_tensors="pt")

    with torch.no_grad():
        outputs = model(**inputs)
        logits = outputs.logits

    assert logits.shape == (1, 2), f"Kích thước logits không hợp lệ: {logits.shape}"
    probs = torch.softmax(logits, dim=-1)
    p_phish = float(probs[0, 1].item())
    p_legit = float(probs[0, 0].item())

    assert abs((p_phish + p_legit) - 1.0) < 1e-4, "Xác suất không chuẩn hóa sum=1"
    assert p_phish > 0.50, f"Kỳ vọng văn bản lừa đảo có p_phish > 0.50, thực tế={p_phish:.4f}"


def test_phobert_branch_integration():
    """Kiểm tra tích hợp PhoBERTBranch trên văn bản lừa đảo và tin tức hợp pháp."""
    branch = PhoBERTBranch()
    assert branch.model is not None, "PhoBERT model chưa được nạp"
    assert branch.tokenizer is not None, "PhoBERT tokenizer chưa được nạp"

    # Văn bản lừa đảo ngân hàng
    phish_dom = "<html><body>Thông báo nâng hạn mức tín dụng MB Bank, bấm vào để xác thực mã OTP gấp trong 24h</body></html>"
    res_phish = branch.analyze(dom=phish_dom, url="http://mb-update.xyz")
    assert res_phish["p_text"] >= 0.50, f"Kỳ vọng p_text >= 0.50, thực tế={res_phish['p_text']}"
    assert res_phish["phobert_prob"] is not None

    # Văn bản hợp pháp không chứa dấu hiệu đe dọa / OTP / APK
    legit_dom = "<html><body>Cổng thông tin điện tử Chính phủ đăng tải các nghị quyết về phát triển kinh tế xã hội</body></html>"
    res_legit = branch.analyze(dom=legit_dom, url="https://chinhphu.vn")
    assert res_legit["p_text"] <= 0.20, f"Kỳ vọng p_text <= 0.20, thực tế={res_legit['p_text']}"


def test_verification_json_saved():
    """Kiểm tra file kết quả kiểm tra test đã được lưu đúng cấu trúc JSON."""
    assert VERIF_JSON.exists(), f"Chưa tìm thấy {VERIF_JSON}"
    data = json.loads(VERIF_JSON.read_text(encoding="utf-8"))
    assert data["status"] == "PASSED"
    assert "test_results" in data
    assert len(data["test_results"]) >= 4
