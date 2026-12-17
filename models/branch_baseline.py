"""Nhánh Baseline: Phân loại URL + Hạ tầng mạng (LightGBM).

Sử dụng vector đặc trưng từ ``models.feature_extractor.URLFeatureExtractor``.
Nếu môi trường chưa cài `lightgbm`, module tự động fallback sang `HistGradientBoostingClassifier`
của scikit-learn để đảm bảo chạy mượt trên CPU máy cá nhân và CI.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

try:
    import joblib
    _JOBLIB_AVAILABLE = True
except ImportError:
    joblib = None
    _JOBLIB_AVAILABLE = False

from models.feature_extractor import URLFeatureExtractor, FEATURE_NAMES

logger = logging.getLogger(__name__)

DEFAULT_WEIGHTS_JOBLIB = Path(__file__).parent / "weights" / "baseline_lgbm.joblib"
DEFAULT_WEIGHTS_JSON = Path(__file__).parent / "weights" / "baseline_lgbm.json"
DEFAULT_WEIGHTS_TXT = Path(__file__).parent / "weights" / "baseline_lgbm.txt"

try:
    import lightgbm as lgb
    _LIGHTGBM_AVAILABLE = True
except ImportError:
    lgb = None
    _LIGHTGBM_AVAILABLE = False

try:
    from sklearn.ensemble import HistGradientBoostingClassifier, GradientBoostingClassifier
    from sklearn.linear_model import LogisticRegression
    _SKLEARN_AVAILABLE = True
except ImportError:
    HistGradientBoostingClassifier = None
    GradientBoostingClassifier = None
    LogisticRegression = None
    _SKLEARN_AVAILABLE = False


class BaselineURLModel:
    """Baseline Classifier cho URL và Hạ tầng mạng theo schema Linh."""

    def __init__(self, extractor: URLFeatureExtractor | None = None, weights_path: Path | str | None = None) -> None:
        self.extractor = extractor or URLFeatureExtractor()
        self.model: Any = None
        self.backend: str = "lightgbm" if _LIGHTGBM_AVAILABLE else "sklearn"
        self.is_fitted: bool = False
        self.feature_names = list(FEATURE_NAMES)
        
        target_weights = Path(weights_path) if weights_path else DEFAULT_WEIGHTS_JOBLIB
        if target_weights.exists() and _JOBLIB_AVAILABLE:
            try:
                self.model = joblib.load(target_weights)
                self.is_fitted = True
                self.backend = "lightgbm_joblib"
            except Exception:
                self._init_model()
                self._warmup_fit()
        else:
            self._init_model()
            self._warmup_fit()

    def _init_model(self) -> None:
        if _LIGHTGBM_AVAILABLE:
            self.model = lgb.LGBMClassifier(
                n_estimators=100,
                learning_rate=0.05,
                max_depth=6,
                num_leaves=31,
                random_state=42,
                verbose=-1,
            )
            self.backend = "lightgbm"
        elif _SKLEARN_AVAILABLE and HistGradientBoostingClassifier is not None:
            self.model = HistGradientBoostingClassifier(
                max_iter=100,
                learning_rate=0.05,
                max_depth=6,
                random_state=42,
            )
            self.backend = "sklearn_hist_gb"
        else:
            self.backend = "heuristic_fallback"

    def _warmup_fit(self) -> None:
        """Huấn luyện khởi động trên tập vector mẫu đại diện để estimator sẵn sàng."""
        if self.model is None or self.backend == "heuristic_fallback":
            return

        X_seed: list[list[float]] = []
        y_seed: list[int] = []

        # 5 mẫu an toàn (độ dài vừa, 0 suspicious tld, 0 homoglyph, age cao)
        for _ in range(10):
            row = [0.0] * len(self.feature_names)
            f_map = {
                "url_length": 25.0,
                "host_length": 15.0,
                "domain_age_days": 2000.0,
                "dns_ttl": 3600.0,
                "cert_age_days": 180.0,
            }
            for k, v in f_map.items():
                if k in self.feature_names:
                    row[self.feature_names.index(k)] = v
            X_seed.append(row)
            y_seed.append(0)

        # 5 mẫu phishing (suspicious tld, homoglyph, age < 7, brand in subdomain)
        for _ in range(10):
            row = [0.0] * len(self.feature_names)
            f_map = {
                "url_length": 65.0,
                "host_length": 35.0,
                "is_suspicious_tld": 1.0,
                "has_brand_in_subdomain": 1.0,
                "is_domain_under_7d": 1.0,
                "domain_age_days": 2.0,
                "is_low_ttl": 1.0,
                "is_cheap_registrar": 1.0,
                "num_sensitive_words": 2.0,
            }
            for k, v in f_map.items():
                if k in self.feature_names:
                    row[self.feature_names.index(k)] = v
            X_seed.append(row)
            y_seed.append(1)

        try:
            self.model.fit(X_seed, y_seed)
            self.is_fitted = True
        except Exception:
            self.is_fitted = False

    def fit(self, X: list[list[float]], y: list[int]) -> BaselineURLModel:
        """Huấn luyện mô hình trên tập X, y."""
        if not X or not y:
            return self

        if self.backend in ("lightgbm", "sklearn_hist_gb") and self.model is not None:
            self.model.fit(X, y)
            self.is_fitted = True
        return self

    def predict_proba(self, X: list[list[float]]) -> list[float]:
        """Dự đoán xác suất phishing [0.0 - 1.0] cho danh sách vector đặc trưng."""
        if not X:
            return []

        if self.is_fitted and self.model is not None:
            try:
                probs = self.model.predict_proba(X)
                return [float(p[1]) for p in probs]
            except Exception:
                pass

        # Fallback scoring dựa trên đặc trưng then chốt khi chưa fit
        return [self._heuristic_score_vector(row) for row in X]

    def predict_single(
        self,
        url: str,
        infrastructure: dict[str, Any] | None = None,
    ) -> tuple[float, dict[str, float]]:
        """Dự đoán cho 1 URL + infrastructure. Trả về (prob, feature_dict)."""
        feats = self.extractor.extract_features(url, infrastructure)
        vec = self.extractor.to_vector(feats)
        probs = self.predict_proba([vec])
        p = probs[0] if probs else 0.0
        return p, feats

    def _heuristic_score_vector(self, row: list[float]) -> float:
        """Bộ tính điểm dự phòng khi model chưa được fit."""
        f_map = dict(zip(self.feature_names, row))
        score = 0.05

        if f_map.get("has_ip_host", 0.0) > 0:
            score += 0.35
        if f_map.get("is_suspicious_tld", 0.0) > 0:
            score += 0.30
        if f_map.get("has_homoglyph", 0.0) > 0:
            score += 0.40
        if f_map.get("has_brand_in_subdomain", 0.0) > 0:
            score += 0.35
        if f_map.get("has_brand_in_path", 0.0) > 0:
            score += 0.20
        if f_map.get("num_subdomains", 0.0) >= 3:
            score += 0.15
        if f_map.get("shannon_entropy", 0.0) > 4.2:
            score += 0.15
        if f_map.get("num_sensitive_words", 0.0) >= 2:
            score += 0.20

        # Hạ tầng mạng
        if f_map.get("is_domain_under_7d", 0.0) > 0:
            score += 0.30
        elif f_map.get("is_domain_under_30d", 0.0) > 0:
            score += 0.20
        if f_map.get("is_low_ttl", 0.0) > 0:
            score += 0.15
        if f_map.get("is_new_cert", 0.0) > 0:
            score += 0.20
        if f_map.get("is_cheap_registrar", 0.0) > 0:
            score += 0.10

        return max(0.01, min(0.99, score))

    def save_weights(self, path: Path | str) -> None:
        """Lưu metadata và trạng thái trọng số ra JSON hoặc joblib."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.suffix == ".joblib" and _JOBLIB_AVAILABLE and self.model is not None:
            joblib.dump(self.model, p)
            return
        meta = {
            "backend": self.backend,
            "is_fitted": self.is_fitted,
            "feature_names": self.feature_names,
            "n_features": len(self.feature_names),
        }
        p.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    def load_weights(self, path: Path | str) -> None:
        """Đọc metadata hoặc model đã fit từ file."""
        p = Path(path)
        if not p.exists():
            return
        if p.suffix == ".joblib" and _JOBLIB_AVAILABLE:
            try:
                self.model = joblib.load(p)
                self.is_fitted = True
                self.backend = "lightgbm_joblib"
                return
            except Exception:
                pass
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            self.backend = data.get("backend", self.backend)
            self.is_fitted = data.get("is_fitted", self.is_fitted)
        except Exception:
            pass
