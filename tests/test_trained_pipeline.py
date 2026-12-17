from pathlib import Path
import pytest
from models.trained_pipeline import MultimodalPipeline, PIPELINE_MODEL_VERSION, PIPELINE_KB_VERSION
from models.feature_extractor import URLFeatureExtractor, FEATURE_NAMES
from models.branch_baseline import BaselineURLModel
from models.branch_phishpedia import PhishpediaBranch
from models.branch_phobert import PhoBERTBranch
from models.stacking_meta import StackingMetaClassifier
from evaluation.benchmark_m4 import calculate_pr_auc, calculate_fpr_at_recall, compute_metrics


@pytest.fixture
def pipe():
    return MultimodalPipeline()


class TestMultimodalPipelineProtocol:
    def test_predict_signature_and_keys(self, pipe):
        res = pipe.predict(
            url="https://example.com/login",
            dom="<html><body>Test</body></html>",
            image_bytes=b"dummy",
            infrastructure={"source": "unavailable"},
        )
        assert isinstance(res, dict)
        assert "is_phishing" in res
        assert isinstance(res["is_phishing"], bool)
        assert "confidence" in res
        assert 0.0 <= res["confidence"] <= 1.0
        assert "brand" in res
        assert "reasons" in res
        assert isinstance(res["reasons"], list)
        assert res["model_version"] == PIPELINE_MODEL_VERSION
        assert res["kb_version"] == PIPELINE_KB_VERSION
        assert "branch_scores" in res

    def test_official_brand_domain_safe(self, pipe):
        res = pipe.predict(
            url="https://vietcombank.com.vn/personal/savings",
            dom="<html><title>Vietcombank</title><body>Ngân hàng Ngoại thương</body></html>",
            infrastructure={"source": "live", "whois": {"domain_age_days": 5000}},
        )
        assert res["is_phishing"] is False
        assert res["confidence"] <= 0.20

    def test_brand_impersonation_detected(self, pipe):
        res = pipe.predict(
            url="http://vietcombank-login-digibank.xyz/auth",
            dom="""<html><title>Vietcombank</title><body>
                <input type="password" name="password">
                <p>Khóa tài khoản trong vòng 24h nếu không cập nhật.</p>
            </body></html>""",
            infrastructure={"source": "live", "whois": {"domain_age_days": 3}},
        )
        assert res["is_phishing"] is True
        assert res["confidence"] >= 0.70
        assert res["brand"] == "Vietcombank"
        codes = [r["code"] for r in res["reasons"]]
        assert "VISUAL_BRAND_IMPERSONATION" in codes

    def test_apk_malware_cue_detected(self, pipe):
        res = pipe.predict(
            url="http://vneid-dvc-capnhat.top/download",
            dom="""<html><title>VNeID Định danh điện tử</title><body>
                <a href="/vneid_update.apk">Tải file APK để cài đặt</a>
                <p>Cấp quyền trợ năng cho ứng dụng</p>
            </body></html>""",
        )
        assert res["is_phishing"] is True
        codes = [r["code"] for r in res["reasons"]]
        assert any("APK" in c for c in codes)

    def test_social_and_vietqr_cues(self, pipe):
        res = pipe.predict(
            url="http://tri-an-momo-qua-tang.site",
            dom="""<html><body>
                <p>Liên hệ Zalo số 0987654321</p>
                <p>Chuyển khoản VietQR vào STK: 123456789 VCB</p>
            </body></html>""",
        )
        assert res["is_phishing"] is True
        codes = [r["code"] for r in res["reasons"]]
        assert "TEXT_ZALO_REDIRECT" in codes or "TEXT_VIETQR_PAYMENT_CUE" in codes

    def test_ablation_mode_runs_cleanly(self):
        pipe_no_text = MultimodalPipeline(enable_branch_text=False)
        res = pipe_no_text.predict(url="https://example.com")
        assert isinstance(res, dict)
        assert res["branch_scores"]["branch_b_phobert"] == 0.05

    def test_empty_inputs_handled(self, pipe):
        res = pipe.predict(url="http://simple.com")
        assert res["is_phishing"] is False


class TestFeatureExtractorAndBaseline:
    def test_feature_extractor_names(self):
        ext = URLFeatureExtractor()
        feats = ext.extract_features("http://test-bank.xyz/login?user=admin")
        assert len(feats) == len(FEATURE_NAMES)
        vec = ext.to_vector(feats)
        assert len(vec) == len(FEATURE_NAMES)
        assert feats["is_suspicious_tld"] == 1.0

    def test_baseline_predict_single(self):
        base = BaselineURLModel()
        prob, feats = base.predict_single("https://clean-example.com/about")
        assert 0.0 <= prob <= 1.0
        assert isinstance(feats, dict)


class TestEvaluationMetrics:
    def test_calculate_pr_auc(self):
        y_true = [1, 1, 0, 0]
        y_scores = [0.9, 0.8, 0.2, 0.1]
        auc = calculate_pr_auc(y_true, y_scores)
        assert auc >= 0.90

    def test_fpr_at_recall(self):
        y_true = [1, 1, 0, 0]
        y_scores = [0.9, 0.8, 0.3, 0.1]
        fpr, thresh = calculate_fpr_at_recall(y_true, y_scores, target_recall=0.90)
        assert fpr == 0.0

    def test_compute_metrics_keys(self):
        m = compute_metrics(
            y_true=[1, 0],
            y_pred=[1, 0],
            y_scores=[0.9, 0.1],
            latencies=[5.0, 10.0],
        )
        assert m["f1_score"] == 1.0
        assert m["pr_auc"] == 1.0
        assert m["fpr_at_90_recall"] == 0.0
        assert m["latency_mean_ms"] == 7.5


class TestPhishpediaLogoMatching:
    def test_phishpedia_logo_impersonation_on_fake_domain(self):
        branch = PhishpediaBranch()
        logo_path = Path(__file__).resolve().parent.parent / "models" / "kb_logos" / "vietcombank.png"
        assert logo_path.exists(), "File logo tham chiếu VCB phải tồn tại"
        img_bytes = logo_path.read_bytes()

        # Attacker dùng logo VCB trên domain lạ không có chữ vietcombank trong DOM
        res = branch.analyze(
            url="http://fake-banking-portal-123.xyz/login",
            dom="<html><title>Trang đăng nhập bảo mật</title><body>Vui lòng nhập mật khẩu</body></html>",
            image_bytes=img_bytes,
        )
        assert res["detected_brand"] == "Vietcombank"
        assert res["is_impersonation"] is True
        assert res["is_official_domain"] is False
        assert res["p_visual"] >= 0.60
        assert "visual_phishpedia_logo" in res["reasons"][0]["evidence"]["matched_by"]

    def test_phishpedia_logo_on_official_domain(self):
        branch = PhishpediaBranch()
        logo_path = Path(__file__).resolve().parent.parent / "models" / "kb_logos" / "techcombank.png"
        assert logo_path.exists()
        img_bytes = logo_path.read_bytes()

        res = branch.analyze(
            url="https://techcombank.com.vn/personal",
            dom="<html><title>Trang chủ</title><body>Chào mừng</body></html>",
            image_bytes=img_bytes,
        )
        assert res["detected_brand"] == "Techcombank"
        assert res["is_official_domain"] is True
        assert res["is_impersonation"] is False
        assert res["p_visual"] <= 0.05


class TestPhoBERTBranchInference:
    def test_phobert_phishing_text_detection(self):
        branch = PhoBERTBranch()
        dom = """<html><body>
            <p>Vietcombank Digibank: Khóa tài khoản trong vòng 24h nếu không xác thực sinh trắc học ngay.</p>
            <p>Quý khách vui lòng nhập mã OTP để mở khóa tài khoản.</p>
        </body></html>"""
        res = branch.analyze(dom=dom, url="http://fake-vcb.xyz/auth")
        assert res["p_text"] >= 0.50
        assert res["urgency_score"] > 0
        codes = [r["code"] for r in res["reasons"]]
        assert any("URGENCY" in c or "PHOBERT" in c for c in codes)

    def test_phobert_legitimate_news_text(self):
        branch = PhoBERTBranch()
        dom = """<html><body>
            <h1>Cổng Thông tin điện tử Chính phủ</h1>
            <p>Thủ tướng Chính phủ chủ trì phiên họp thúc đẩy phát triển kinh tế xã hội và bảo đảm an sinh.</p>
        </body></html>"""
        res = branch.analyze(dom=dom, url="https://chinhphu.vn/tin-tuc")
        assert res["p_text"] <= 0.15
        assert res["has_apk"] is False
        assert res["urgency_score"] == 0.0


class TestPhungM5LocalContract:
    def test_predict_multimodal_contract_and_keys(self):
        from models.trained_pipeline import predict_multimodal
        res = predict_multimodal(
            url="https://example.com/test",
            dom="<html><body>Safe Content</body></html>",
            image_bytes=b"sample_image_bytes_1234567890",
            infrastructure={"source": "live", "whois": {"domain_age_days": 1000}},
        )
        assert isinstance(res, dict)
        assert "is_phishing" in res and isinstance(res["is_phishing"], bool)
        assert "verdict" in res and res["verdict"] in ("phishing", "legitimate", "suspicious")
        assert "confidence" in res and 0.0 <= res["confidence"] <= 1.0
        assert "risk_score" in res and 0.0 <= res["risk_score"] <= 1.0
        assert "p_url" in res and 0.0 <= res["p_url"] <= 1.0
        assert "p_visual" in res
        assert "p_text" in res
        assert "stacking_score" in res
        assert "reasons" in res and isinstance(res["reasons"], list)
        assert "model_versions" in res and isinstance(res["model_versions"], dict)
        assert "missing_modalities" in res and isinstance(res["missing_modalities"], list)
        assert "inference_ms" in res and res["inference_ms"] >= 0.0
        assert "latency_breakdown_ms" in res

    def test_missing_modalities_reported(self):
        from models.trained_pipeline import predict_multimodal
        res = predict_multimodal(
            url="https://clean-example.com",
            dom="",
            image_bytes=b"",
            infrastructure=None,
        )
        assert "dom" in res["missing_modalities"]
        assert "image" in res["missing_modalities"]
        assert "infrastructure" in res["missing_modalities"]

    def test_model_not_installed_raises(self, tmp_path):
        from models.trained_pipeline import load_models, ModelNotInstalledError
        with pytest.raises(ModelNotInstalledError) as exc_info:
            load_models(tmp_path)
        assert "MODEL_NOT_INSTALLED" in str(exc_info.value)
        assert exc_info.value.code == "MODEL_NOT_INSTALLED"

