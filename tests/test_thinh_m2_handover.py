"""Test suite cho giai đoạn bàn giao M2 Thịnh -> Bảo (M4).

Kiểm tra:
1. Việc 1: Validation report, missing samples, multimodal manifest.
2. Việc 2: PhoBERT predictions trên DOM thật của Thịnh (không fix 0.05).
3. Việc 3: Phishpedia predictions trên screenshot thật của Thịnh (Deep visual).
4. Việc 4: predict_multimodal với và không có DOM/ảnh, xử lý khuyết modality, cảnh báo M3 pending.
"""
import json
from pathlib import Path
import pandas as pd
import pytest

from models.trained_pipeline import predict_multimodal, MultimodalPipeline

ROOT_DIR = Path(__file__).resolve().parent.parent
INPUT_THINH_DIR = ROOT_DIR / "m2_pilot_handover"


class TestThinhM2DataValidation:
    """A. Việc 1: Kiểm tra các artifact thẩm định dữ liệu Thịnh."""

    def test_validation_report_exists_and_valid(self):
        report_path = INPUT_THINH_DIR / "data_validation_report.json"
        assert report_path.exists(), "Thiếu file data_validation_report.json"
        
        data = json.loads(report_path.read_text(encoding="utf-8"))
        assert "summary" in data
        assert data["summary"]["total_manifest_samples"] == 7
        assert data["summary"]["valid_manifest_samples"] == 7
        assert data["summary"]["total_raw_folders"] == 10
        assert data["summary"]["missing_dom_samples"] == 1
        assert data["summary"]["missing_screenshot_samples"] == 1
        assert data["summary"]["phishing_samples_count"] == 0, "Cảnh báo: Thịnh chưa cung cấp mẫu phishing!"
        
        # Kiểm tra 0 domain leakage
        assert data["domain_leakage_audit"]["overlap_count"] == 0
        assert data["domain_leakage_audit"]["is_clean_domain_split"] is True

    def test_missing_samples_csv_exists_and_accurate(self):
        missing_path = INPUT_THINH_DIR / "missing_samples.csv"
        assert missing_path.exists(), "Thiếu file missing_samples.csv"
        
        df = pd.read_csv(missing_path)
        sample_ids = df["sample_id"].tolist()
        assert "ncsc_gov.vn_d68ed633" in sample_ids, "Phải ghi nhận mẫu crawl lỗi ncsc"
        assert "vnexpress_net_ac99c2cc" in sample_ids, "Phải ghi nhận mẫu bỏ sót vnexpress"
        assert "wikipedia_org_1868061f" in sample_ids, "Phải ghi nhận mẫu bỏ sót wikipedia"
        assert "GLOBAL_DEFECT_ZERO_PHISHING" in sample_ids, "Phải cảnh báo thiếu class phishing"

    def test_multimodal_manifest_exists_and_verified(self):
        multi_path = INPUT_THINH_DIR / "multimodal_manifest.csv"
        assert multi_path.exists(), "Thiếu file multimodal_manifest.csv"
        
        df = pd.read_csv(multi_path)
        assert len(df) == 10, "Multimodal manifest phải bao gồm toàn bộ 10 sample folders"
        assert "verification_status" in df.columns
        assert "dom_exists" in df.columns
        assert "screenshot_exists" in df.columns


class TestPhoBERTPredictionsOnThinhData:
    """B. Việc 2: Kiểm tra dự đoán PhoBERT trên DOM thật của Thịnh."""

    def test_phobert_predictions_file_valid(self):
        pred_path = INPUT_THINH_DIR / "phobert_predictions.csv"
        assert pred_path.exists(), "Thiếu file phobert_predictions.csv"
        
        df = pd.read_csv(pred_path)
        assert len(df) == 10
        assert "score_phobert" in df.columns
        assert "processing_status" in df.columns
        
        # Các mẫu thành công phải có điểm thực tế từ Transformer, không được là 0.05 cố định
        success_rows = df[df["processing_status"] == "success_transformer_inference"]
        assert len(success_rows) == 9, "9 mẫu có DOM phải chạy thành công Transformer"
        for _, r in success_rows.iterrows():
            score = float(r["score_phobert"])
            assert 0.0 <= score <= 1.0
            assert score != 0.05, f"Lỗi: Điểm cố định 0.05 trên {r['sample_id']}"
            assert int(r["clean_text_length"]) > 500


class TestPhishpediaPredictionsOnThinhData:
    """C. Việc 3: Kiểm tra dự đoán Phishpedia trên screenshot thật của Thịnh."""

    def test_phishpedia_predictions_file_valid(self):
        pred_path = INPUT_THINH_DIR / "phishpedia_predictions.csv"
        assert pred_path.exists(), "Thiếu file phishpedia_predictions.csv"
        
        df = pd.read_csv(pred_path)
        assert len(df) == 10
        assert "detected_brand" in df.columns
        assert "score_branch_a" in df.columns
        assert "similarity_score" in df.columns

        # Mẫu ncsc bị lỗi screenshot
        ncsc_row = df[df["sample_id"] == "ncsc_gov.vn_d68ed633"].iloc[0]
        assert ncsc_row["processing_status"] == "error_missing_screenshot"


class TestPredictMultimodalContract:
    """D. Việc 4: Kiểm tra hợp đồng predict_multimodal và xử lý khuyết modality."""

    def test_predict_with_both_dom_and_image(self):
        # Tạo dummy valid PNG bytes 100x100
        from PIL import Image
        import io
        buf = io.BytesIO()
        im = Image.new("RGB", (100, 100), color=(255, 0, 0))
        im.save(buf, format="PNG")
        img_bytes = buf.getvalue()

        res = predict_multimodal(
            url="https://tuoitre.vn",
            dom="<html><title>Báo Tuổi Trẻ</title><body>Tin tức mới nhất trong ngày</body></html>",
            image_bytes=img_bytes,
            infrastructure=None,
        )
        assert isinstance(res, dict)
        assert res["p_url"] is not None
        assert res["p_visual"] is not None
        assert res["p_text"] is not None
        assert "image" not in res["missing_modalities"]
        assert "dom" not in res["missing_modalities"]
        assert "infrastructure" in res["missing_modalities"]
        assert res["pipeline_completed"] is False
        assert res["m3_status"] == "pending_linh_infrastructure"

    def test_predict_without_dom(self):
        from PIL import Image
        import io
        buf = io.BytesIO()
        im = Image.new("RGB", (100, 100), color=(0, 255, 0))
        im.save(buf, format="PNG")
        img_bytes = buf.getvalue()

        res = predict_multimodal(
            url="https://tuoitre.vn",
            dom="",
            image_bytes=img_bytes,
            infrastructure=None,
        )
        assert res["p_text"] is None, "Khi thiếu DOM, p_text phải trả về None"
        assert "dom" in res["missing_modalities"]
        assert res["p_visual"] is not None

    def test_predict_without_image(self):
        res = predict_multimodal(
            url="https://tuoitre.vn",
            dom="<html><body>Nội dung bài báo không có ảnh chụp</body></html>",
            image_bytes=b"",
            infrastructure=None,
        )
        assert res["p_visual"] is None, "Khi thiếu ảnh, p_visual phải trả về None"
        assert "image" in res["missing_modalities"]
        assert res["p_text"] is not None

    def test_predict_without_both_dom_and_image(self):
        res = predict_multimodal(
            url="https://simple-news.com",
            dom="",
            image_bytes=b"",
            infrastructure=None,
        )
        assert res["p_visual"] is None
        assert res["p_text"] is None
        assert "dom" in res["missing_modalities"]
        assert "image" in res["missing_modalities"]
        assert "infrastructure" in res["missing_modalities"]
        assert res["pipeline_completed"] is False
