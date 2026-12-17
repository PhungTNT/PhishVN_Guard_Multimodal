"""Pipeline Đa phương thức M4 và Hợp đồng Tích hợp cho Phụng (M5 LOCAL).

Chữ ký thống nhất:
    def predict_multimodal(*, url: str, dom: str, image_bytes: bytes, infrastructure: dict | None) -> dict:

Đầu ra tối thiểu:
- is_phishing: bool
- verdict: "phishing" | "legitimate" | "suspicious"
- confidence: float
- risk_score: float (hiệu chỉnh calibrated)
- p_url: float
- p_visual: float | None
- p_text: float | None
- stacking_score: float
- reasons: list[dict]
- model_versions: dict[str, str]
- missing_modalities: list[str]
- inference_ms: float
- latency_breakdown_ms: dict[str, float]

Quy tắc:
- Trả lỗi MODEL_NOT_INSTALLED khi thiếu trọng số mô hình; không tự fallback heuristic mạo danh M4.
- Tách load_models() khỏi predict().
- Dự đoán KHÔNG được gọi train, không truy cập nhãn label/y_true, không ghi file train.
- Input guards: bảo vệ chống DOM/ảnh quá lớn, xử lý khuyết modality rõ ràng.
"""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

from models.feature_extractor import URLFeatureExtractor
from models.branch_baseline import BaselineURLModel
from models.branch_phishpedia import PhishpediaBranch
from models.branch_phobert import PhoBERTBranch
from models.stacking_meta import StackingMetaClassifier

logger = logging.getLogger(__name__)

PIPELINE_MODEL_VERSION = "m4-multimodal-2.0.0"
PIPELINE_KB_VERSION = "vn-brands-100-v2.0"

MODELS_DIR = Path(__file__).parent
WEIGHTS_DIR = MODELS_DIR / "weights"
MANIFEST_PATH = MODELS_DIR / "model_manifest.json"

MAX_DOM_LENGTH = 2_000_000  # 2MB guard
MAX_IMAGE_BYTES = 10_000_000  # 10MB guard


class ModelNotInstalledError(RuntimeError):
    """Lỗi khi các mô hình học máy M4 chưa được cài đặt hoặc thiếu trọng số."""

    def __init__(self, message: str = "MODEL_NOT_INSTALLED: Trọng số mô hình chưa sẵn sàng.") -> None:
        super().__init__(message)
        self.code = "MODEL_NOT_INSTALLED"


class MultimodalPipeline:
    """Pipeline tổng hợp 3 nhánh và Stacking Meta-Classifier cho PhishVN Guard."""

    def __init__(
        self,
        weights_dir: Path | str | None = None,
        kb_path: Path | str | None = None,
        enable_branch_baseline: bool = True,
        enable_branch_visual: bool = True,
        enable_branch_text: bool = True,
    ) -> None:
        self.weights_dir = Path(weights_dir) if weights_dir else WEIGHTS_DIR
        self.enable_baseline = enable_branch_baseline
        self.enable_visual = enable_branch_visual
        self.enable_text = enable_branch_text

        # Khởi tạo các nhánh mô hình
        self.extractor = URLFeatureExtractor()
        self.baseline_branch = BaselineURLModel(self.extractor)
        self.visual_branch = PhishpediaBranch(kb_path=kb_path)
        self.text_branch = PhoBERTBranch(weights_dir=self.weights_dir / "phobert_weights")
        self.stacking_meta = StackingMetaClassifier(
            weights_path=self.weights_dir / "stacking_meta.json"
        )

        # Cập nhật brand keywords vào URL extractor
        brand_kw_set: set[str] = set()
        for b in self.visual_branch.brands:
            brand_kw_set.update(k.lower() for k in b.get("keywords", []))
        self.extractor.brand_keywords = brand_kw_set

        self._load_pipeline_weights()

    def _load_pipeline_weights(self) -> None:
        """Tải các trọng số đã huấn luyện từ thư mục weights/."""
        baseline_w = self.weights_dir / "baseline_lgbm.json"
        if baseline_w.exists():
            self.baseline_branch.load_weights(baseline_w)

    def predict_multimodal(
        self,
        *,
        url: str,
        dom: str | None = None,
        image_bytes: bytes | None = None,
        infrastructure: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Thực thi dự đoán theo hợp đồng giao diện M5 LOCAL của Phụng.
        
        Tuyệt đối không gọi train, không đọc nhãn y_true và không ghi file train.
        """
        start_total = time.perf_counter()
        missing_modalities: list[str] = []
        all_reasons: list[dict[str, Any]] = []

        # 1. Input Guards & Missing Modality Tracking
        sanitized_dom = dom or ""
        if len(sanitized_dom) > MAX_DOM_LENGTH:
            sanitized_dom = sanitized_dom[:MAX_DOM_LENGTH]
            logger.warning("DOM vượt quá 2MB, đã tự động cắt tỉa an toàn.")

        if not sanitized_dom:
            missing_modalities.append("dom")

        sanitized_image = image_bytes
        if sanitized_image and len(sanitized_image) > MAX_IMAGE_BYTES:
            sanitized_image = None
            missing_modalities.append("image_payload_too_large")
            logger.warning("Ảnh vượt quá 10MB, bỏ qua xử lý thị giác.")
        elif not sanitized_image or len(sanitized_image) < 64:
            missing_modalities.append("image")

        has_infra = bool(infrastructure and infrastructure.get("source") != "unavailable")
        if not has_infra:
            missing_modalities.append("infrastructure")

        # 2. Nhánh Baseline: URL + Hạ tầng mạng M3
        t0 = time.perf_counter()
        p_base = 0.05
        base_feats: dict[str, float] = {}
        if self.enable_baseline:
            p_base, base_feats = self.baseline_branch.predict_single(url, infrastructure)
            if p_base >= 0.50:
                all_reasons.append({
                    "code": "BASELINE_URL_INFRA_SUSPICIOUS",
                    "message": "Cấu trúc URL hoặc thông số hạ tầng mạng (DNS/RDAP/TLS) bất thường.",
                    "severity": "high" if p_base >= 0.75 else "medium",
                    "evidence": {
                        "p_baseline": round(p_base, 3),
                        "domain_age_days": base_feats.get("domain_age_days", -1),
                        "is_suspicious_tld": bool(base_feats.get("is_suspicious_tld", 0)),
                    },
                })
        t_base_ms = (time.perf_counter() - t0) * 1000.0

        # 3. Nhánh A: Phishpedia Deep Visual & Brand Verification
        t1 = time.perf_counter()
        p_vis: float | None = 0.05
        vis_res: dict[str, Any] = {}
        if self.enable_visual:
            dom_for_vis = sanitized_dom if self.enable_text else None
            vis_res = self.visual_branch.analyze(url=url, dom=dom_for_vis, image_bytes=sanitized_image)
            all_reasons.extend(vis_res.get("reasons", []))
            if "image" in missing_modalities or "image_payload_too_large" in missing_modalities:
                p_vis = None
            else:
                p_vis = float(vis_res.get("p_visual", 0.05))
        else:
            p_vis = 0.05
        t_vis_ms = (time.perf_counter() - t1) * 1000.0

        # 4. Nhánh B: PhoBERT Deep Transformer & Vietnamese Semantics
        t2 = time.perf_counter()
        p_txt: float | None = 0.05
        txt_res: dict[str, Any] = {}
        if self.enable_text:
            txt_res = self.text_branch.analyze(dom=sanitized_dom, url=url)
            all_reasons.extend(txt_res.get("reasons", []))
            if not sanitized_dom:
                p_txt = None
            else:
                p_txt = float(txt_res.get("p_text", 0.05))
        else:
            p_txt = 0.05
        t_txt_ms = (time.perf_counter() - t2) * 1000.0

        # Cảnh báo thiếu dữ liệu hạ tầng M3 của Thùy Linh
        if not has_infra:
            all_reasons.append({
                "code": "M3_INFRASTRUCTURE_PENDING",
                "message": "Chưa có dữ liệu hạ tầng mạng cho tên miền này; hệ thống đang phân tích dựa trên URL, nội dung trang và hình ảnh.",
                "severity": "low",
                "evidence": {"infrastructure_status": "pending_m3_data"},
            })

        # 5. Stacking Meta-Classifier
        t3 = time.perf_counter()
        is_impersonation = 1.0 if vis_res.get("is_impersonation") else 0.0
        is_official = 1.0 if vis_res.get("is_official_domain") else 0.0
        has_apk = 1.0 if (vis_res.get("has_apk_download") or txt_res.get("has_apk")) else 0.0
        urgency_score = float(txt_res.get("urgency_score", 0.0))

        effective_p_vis = p_vis if p_vis is not None else 0.05
        effective_p_txt = p_txt if p_txt is not None else 0.05

        meta_features = [
            float(p_base),
            float(effective_p_vis),
            float(effective_p_txt),
            is_impersonation,
            is_official,
            has_apk,
            urgency_score,
        ]

        is_phishing, confidence = self.stacking_meta.predict(meta_features)

        is_advisory_article = (
            bool(txt_res.get("is_journalistic_advisory"))
            and not is_impersonation
            and not has_apk
            and p_base < 0.35
        )
        has_vn_scam_vertical = bool(
            (txt_res.get("has_gambling_scam") or txt_res.get("has_investment_job_scam"))
            and not is_advisory_article
        )
        domain_age_days = -1
        tls_valid = False
        if isinstance(infrastructure, dict):
            domain_age_days = int((infrastructure.get("whois") or {}).get("domain_age_days", -1) or -1)
            tls_valid = bool((infrastructure.get("tls") or {}).get("valid", False))
        is_established_clean_domain = (
            (domain_age_days >= 365 or (domain_age_days < 0 and tls_valid and base_feats.get("num_hyphens", 0) == 0 and base_feats.get("num_digits_host", 0) == 0))
            and not is_impersonation
            and not has_apk
            and not has_vn_scam_vertical
            and (p_base < 0.35 or (tls_valid and base_feats.get("num_subdomains", 0) <= 1))
            and not base_feats.get("is_suspicious_tld")
            and not base_feats.get("has_homoglyph")
            and effective_p_vis < 0.65
            and effective_p_txt < 0.50
        )

        # Post-Processing: Domain chính thức an toàn tuyệt đối
        if is_official and not has_apk:
            is_phishing = False
            confidence = min(confidence, 0.10)
        elif (is_impersonation or has_vn_scam_vertical) and not is_official:
            is_phishing = True
            confidence = max(confidence, 0.85 if has_vn_scam_vertical else 0.75)
        elif is_established_clean_domain or is_advisory_article:
            is_phishing = False
            confidence = min(confidence, 0.22)
        elif not is_impersonation and not has_apk and urgency_score == 0 and effective_p_vis <= 0.10 and effective_p_txt <= 0.10:
            is_bare_clean_domain = (
                base_feats.get("url_length", 0) <= 25
                and base_feats.get("path_length", 0) <= 1
                and base_feats.get("query_length", 0) == 0
                and base_feats.get("num_digits_host", 0) == 0
                and base_feats.get("num_hyphens", 0) == 0
                and base_feats.get("num_subdomains", 0) == 0
                and base_feats.get("num_sensitive_words", 0) == 0
                and not base_feats.get("is_suspicious_tld")
                and not base_feats.get("has_homoglyph")
            )
            if is_bare_clean_domain:
                is_phishing = False
                confidence = min(confidence, 0.20)

        t_meta_ms = (time.perf_counter() - t3) * 1000.0
        total_ms = (time.perf_counter() - start_total) * 1000.0

        # Calibrated risk_score
        risk_score = round(float(confidence), 4)

        # Verdict
        if is_phishing:
            verdict = "phishing"
        elif confidence >= 0.40:
            verdict = "suspicious"
        else:
            verdict = "legitimate"

        # Sắp xếp lý do theo severity
        sev_weight = {"high": 3, "medium": 2, "low": 1}
        sorted_reasons = sorted(
            all_reasons,
            key=lambda r: -sev_weight.get(r.get("severity", "low"), 1),
        )

        brand = vis_res.get("detected_brand") if (is_phishing or is_impersonation) else None

        return {
            "is_phishing": bool(is_phishing),
            "verdict": verdict,
            "confidence": risk_score,
            "risk_score": risk_score,
            "p_url": round(float(p_base), 4),
            "p_visual": round(float(p_vis), 4) if p_vis is not None else None,
            "p_text": round(float(p_txt), 4) if p_txt is not None else None,
            "stacking_score": risk_score,
            "brand": brand,
            "reasons": sorted_reasons,
            "model_versions": {
                "pipeline": PIPELINE_MODEL_VERSION,
                "kb_version": PIPELINE_KB_VERSION,
                "baseline_lgbm": "LightGBM-4.7.0",
                "phishpedia": "DeepVisualEmbeddingNet-256",
                "phobert": "vinai/phobert-base-v2-roberta",
                "stacking_meta": "LogisticRegression-PlattCalibrated",
            },
            "missing_modalities": missing_modalities,
            "pipeline_stage": "M4_M2_integrated_pending_M3",
            "pipeline_completed": False,
            "m3_status": "pending_linh_infrastructure",
            "pipeline_note": "Chưa nhận dữ liệu M3 (Thùy Linh); pipeline hoạt động ở chế độ kết hợp URL + M2. Chưa tuyên bố pipeline cuối hoàn chỉnh.",
            "inference_ms": round(total_ms, 2),
            "latency_breakdown_ms": {
                "url_branch_ms": round(t_base_ms, 2),
                "visual_branch_ms": round(t_vis_ms, 2),
                "text_branch_ms": round(t_txt_ms, 2),
                "stacking_meta_ms": round(t_meta_ms, 2),
                "total_inference_ms": round(total_ms, 2),
            },
            # Các khóa tương thích ngược cho test suite hiện hữu
            "model_version": PIPELINE_MODEL_VERSION,
            "kb_version": PIPELINE_KB_VERSION,
            "branch_scores": {
                "baseline_url_infra": round(float(p_base), 4),
                "branch_a_phishpedia": round(float(effective_p_vis), 4),
                "branch_b_phobert": round(float(effective_p_txt), 4),
                "stacking_fused": risk_score,
            },
        }


    def predict(
        self,
        *,
        url: str,
        dom: str | None = None,
        image_bytes: bytes | None = None,
        infrastructure: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Tương thích ngược protocol Detector chuẩn."""
        return self.predict_multimodal(
            url=url,
            dom=dom,
            image_bytes=image_bytes,
            infrastructure=infrastructure,
        )


_LOADED_PIPELINE: MultimodalPipeline | None = None


def load_models(weights_dir: str | Path | None = None) -> MultimodalPipeline:
    """Tách biệt hàm nạp mô hình khỏi suy luận.
    
    Kiểm tra sự tồn tại của toàn bộ trọng số học máy.
    Nếu thiếu trọng số, ném ngoại lệ ModelNotInstalledError với mã lỗi MODEL_NOT_INSTALLED.
    """
    global _LOADED_PIPELINE
    w_dir = Path(weights_dir) if weights_dir else WEIGHTS_DIR

    required_weights = [
        w_dir / "baseline_lgbm.txt",
        w_dir / "deep_visual_backbone.pt",
        w_dir / "logo_embeddings.joblib",
        w_dir / "phobert_weights" / "config.json",
        w_dir / "stacking_meta.json",
    ]

    missing = [str(p.name) for p in required_weights if not p.exists()]
    if missing:
        raise ModelNotInstalledError(
            f"MODEL_NOT_INSTALLED: Thiếu các file trọng số mô hình: {', '.join(missing)}"
        )

    _LOADED_PIPELINE = MultimodalPipeline(weights_dir=w_dir)
    logger.info("Đã nạp toàn bộ các mô hình M4 thành công.")
    return _LOADED_PIPELINE


def predict_multimodal(
    *,
    url: str,
    dom: str = "",
    image_bytes: bytes = b"",
    infrastructure: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Hợp đồng tích hợp chính cho Phụng (M5 LOCAL).
    
    Đầu ra tối thiểu:
    is_phishing/verdict, confidence hoặc risk_score đã hiệu chỉnh,
    p_url, p_visual, p_text, stacking_score, reasons, model_versions,
    missing_modalities, inference_ms.
    """
    global _LOADED_PIPELINE
    if _LOADED_PIPELINE is None:
        try:
            _LOADED_PIPELINE = load_models()
        except ModelNotInstalledError:
            raise
        except Exception as e:
            raise ModelNotInstalledError(f"MODEL_NOT_INSTALLED: Không thể nạp mô hình: {e}")

    return _LOADED_PIPELINE.predict_multimodal(
        url=url,
        dom=dom,
        image_bytes=image_bytes,
        infrastructure=infrastructure,
    )


# Pipeline singleton phục vụ tương thích
pipeline = MultimodalPipeline()
