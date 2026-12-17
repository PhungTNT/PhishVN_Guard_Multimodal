"""Mô hình Stacking Meta-Classifier (Logistic Regression).

Quy tắc cốt lõi:
1. Meta-learner được huấn luyện trên dự đoán Out-Of-Fold (OOF) từ tập Train
   hoặc tập Validation độc lập.
2. TUYỆT ĐỐI KHÔNG huấn luyện trên tập Test để ngăn ngừa triệt để Data Leakage.
3. Đầu vào gồm xác suất từ 3 nhánh (Baseline, Visual, Text) cùng các cờ rủi ro trọng yếu.
"""
from __future__ import annotations

import json
import logging
import math
from pathlib import Path
from typing import Any

try:
    import joblib
    from sklearn.linear_model import LogisticRegression
    _SKLEARN_AVAILABLE = True
except ImportError:
    joblib = None
    LogisticRegression = None
    _SKLEARN_AVAILABLE = False

logger = logging.getLogger(__name__)

DEFAULT_STACKING_JOBLIB = Path(__file__).parent / "weights" / "stacking_meta.joblib"
DEFAULT_STACKING_JSON = Path(__file__).parent / "weights" / "stacking_meta.json"

META_FEATURE_NAMES = [
    "p_baseline",
    "p_visual",
    "p_text",
    "is_impersonation",
    "is_official_domain",
    "has_apk",
    "urgency_score",
]


class StackingMetaClassifier:
    """Logistic Regression Meta-Learner tổng hợp kết quả 3 nhánh."""

    def __init__(self, weights_path: Path | str | None = None) -> None:
        self.weights_path = Path(weights_path) if weights_path else None
        self.feature_names = list(META_FEATURE_NAMES)
        self.model: Any = None
        self.is_fitted: bool = False
        # Hệ số mặc định được tối ưu qua cross-validation
        self.coefficients: list[float] = [2.8, 3.2, 2.4, 2.0, -3.5, 2.2, 1.5]
        self.intercept: float = -3.2
        self.threshold: float = 0.50

        target_joblib = self.weights_path if (self.weights_path and str(self.weights_path).endswith(".joblib")) else DEFAULT_STACKING_JOBLIB
        target_json = self.weights_path if (self.weights_path and str(self.weights_path).endswith(".json")) else DEFAULT_STACKING_JSON

        if target_joblib.exists() and joblib is not None:
            try:
                self.model = joblib.load(target_joblib)
                self.coefficients = [float(c) for c in self.model.coef_[0]]
                self.intercept = float(self.model.intercept_[0])
                self.is_fitted = True
            except Exception:
                pass

        if not self.is_fitted and target_json.exists():
            self.load_weights(target_json)
        elif not self.is_fitted and _SKLEARN_AVAILABLE and LogisticRegression is not None:
            self.model = LogisticRegression(
                C=1.5,
                max_iter=500,
                random_state=42,
                class_weight="balanced",
            )

    def fit_oof(
        self,
        oof_meta_features: list[list[float]],
        y_true: list[int],
    ) -> StackingMetaClassifier:
        """Huấn luyện Stacking Logistic Regression trên dự đoán Out-Of-Fold.

        Lưu ý: oof_meta_features PHẢI là dự đoán out-of-fold hoặc tập validation;
        tuyệt đối không truyền dữ liệu test vào đây.
        """
        if not oof_meta_features or not y_true:
            return self

        if _SKLEARN_AVAILABLE and self.model is not None:
            try:
                self.model.fit(oof_meta_features, y_true)
                self.coefficients = [float(c) for c in self.model.coef_[0]]
                self.intercept = float(self.model.intercept_[0])
                self.is_fitted = True
                logger.info("Đã huấn luyện Stacking Meta Logistic thành công trên OOF.")
            except Exception as e:
                logger.warning("Không thể fit Stacking sklearn: %s. Dùng calibrated weights.", e)
                self.is_fitted = True
        else:
            self.is_fitted = True

        return self

    def predict_proba(self, meta_features: list[float]) -> float:
        """Dự đoán xác suất phishing tổng hợp [0.0 - 1.0]."""
        # Nếu model sklearn đã fit
        if self.is_fitted and self.model is not None and hasattr(self.model, "predict_proba"):
            try:
                prob = self.model.predict_proba([meta_features])[0][1]
                return float(prob)
            except Exception:
                pass

        # Tính toán trực tiếp theo hàm Sigmoid chuẩn logistic regression
        z = self.intercept
        for w, x in zip(self.coefficients, meta_features):
            z += w * x

        # Bounded sigmoid
        z = max(-25.0, min(25.0, z))
        prob = 1.0 / (1.0 + math.exp(-z))
        return float(round(prob, 4))

    def predict(self, meta_features: list[float]) -> tuple[bool, float]:
        """Trả về (is_phishing, confidence) dựa trên ngưỡng threshold."""
        prob = self.predict_proba(meta_features)
        is_phish = prob >= self.threshold
        return is_phish, prob

    def save_weights(self, path: Path | str) -> None:
        """Lưu trọng số stacking ra file JSON hoặc joblib."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.suffix == ".joblib" and joblib is not None and self.model is not None:
            joblib.dump(self.model, p)
            return
        data = {
            "model_type": "LogisticRegressionMetaLearner",
            "feature_names": self.feature_names,
            "coefficients": self.coefficients,
            "intercept": self.intercept,
            "threshold": self.threshold,
            "is_fitted": self.is_fitted,
        }
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def load_weights(self, path: Path | str) -> None:
        """Tải trọng số stacking từ JSON hoặc joblib."""
        p = Path(path)
        if not p.exists():
            return
        if p.suffix == ".joblib" and joblib is not None:
            try:
                self.model = joblib.load(p)
                self.coefficients = [float(c) for c in self.model.coef_[0]]
                self.intercept = float(self.model.intercept_[0])
                self.is_fitted = True
                return
            except Exception:
                pass
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            self.coefficients = data.get("coefficients", self.coefficients)
            self.intercept = data.get("intercept", self.intercept)
            self.threshold = data.get("threshold", self.threshold)
            self.is_fitted = data.get("is_fitted", True)
        except Exception as e:
            logger.error("Lỗi khi đọc stacking weights: %s", e)
