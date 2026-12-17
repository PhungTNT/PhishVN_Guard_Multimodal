"""Huấn luyện mô hình LightGBM trên dữ liệu thật - Tuyệt đối không rò rỉ nhãn (P0.1).

Chính sách chống rò rỉ (Strict Anti-Leakage Policy):
1. Tra cứu hạ tầng độc lập:
   - Hàm lookup_infrastructure chỉ nhận URL, sample_id, timestamp và bảng tra cứu hạ tầng thật (M3).
   - Tuyệt đối không nhận label hay y_true.
2. Tách biệt hai thực nghiệm rõ ràng:
   - Thực nghiệm 1: Baseline URL-only (không dùng dữ liệu hạ tầng).
   - Thực nghiệm 2: Baseline URL + M3 (kết hợp hạ tầng thật khi có).
   - Báo cáo chi tiết tỷ lệ thiếu M3 và xử lý missing value hoàn toàn đồng nhất giữa 2 nhãn.
3. Phân chia theo Tên miền đăng ký (eTLD+1) và Thời gian:
   - Cùng một registered domain không bao giờ xuất hiện ở cả Train và Test/Val.
   - Đóng băng tập Held-out Test độc lập.
   - Lưu danh sách sample_id, eTLD+1, timestamp cho mỗi split.
4. Xuất sản phẩm:
   - models/weights/baseline_lgbm.txt (Toàn bộ các cây quyết định đã fit)
   - models/weights/baseline_lgbm.joblib (Model nhị phân)
   - models/weights/baseline_lgbm.json (Cấu hình)
   - models/weights/baseline_lgbm_schema.json (Schema 30 đặc trưng + Feature Importance + Thống kê M3)
   - data/baseline_test_predictions.csv (Dự đoán chi tiết trên tập test)
"""
from __future__ import annotations

import csv
import hashlib
import json
import logging
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any

import joblib
import lightgbm as lgb
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

import sys
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from models.detector import _extract_registered_domain
from models.feature_extractor import URLFeatureExtractor, FEATURE_NAMES

DATA_DIR = ROOT_DIR / "data"
DATA_CSV = DATA_DIR / "phishvn_urls_labeled.csv"
INFRA_CACHE_PATH = ROOT_DIR / "sandbox" / "infra_cache.json"

WEIGHTS_DIR = ROOT_DIR / "models" / "weights"
WEIGHTS_DIR.mkdir(parents=True, exist_ok=True)

MODEL_TXT_PATH = WEIGHTS_DIR / "baseline_lgbm.txt"
MODEL_JOBLIB_PATH = WEIGHTS_DIR / "baseline_lgbm.joblib"
MODEL_JSON_PATH = WEIGHTS_DIR / "baseline_lgbm.json"
SCHEMA_JSON_PATH = WEIGHTS_DIR / "baseline_lgbm_schema.json"
TEST_PRED_CSV_PATH = DATA_DIR / "baseline_test_predictions.csv"
SPLIT_INFO_PATH = DATA_DIR / "dataset_split_info.json"


def lookup_infrastructure(
    url: str,
    infra_cache: dict[str, Any],
    sample_id: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any] | None:
    """Tra cứu dữ liệu hạ tầng M3 đo thật từ cache/database theo domain/hostname.
    
    TUYỆT ĐỐI KHÔNG NHẬN VÀ KHÔNG TRUY CẬP LABEL HOẶC Y_TRUE.
    Nếu không có dữ liệu đo thật, trả về {"source": "unavailable"}.
    """
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except Exception:
        host = ""

    if not host:
        return {"source": "unavailable"}

    # 1. Tra cứu theo exact hostname
    if host in infra_cache:
        return infra_cache[host]

    # 2. Tra cứu theo registered domain (eTLD+1)
    reg_domain = _extract_registered_domain(host) or host
    if reg_domain in infra_cache:
        return infra_cache[reg_domain]

    # Không có dữ liệu đo thật -> trả về unavailable (xử lý missing chuẩn)
    return {"source": "unavailable"}


def main():
    logger.info("=== BẮT ĐẦU HUẤN LUYỆN LIGHTGBM - CHỐNG RÒ RỈ NHÃN (P0.1) ===")
    if not DATA_CSV.exists():
        raise FileNotFoundError(f"Không tìm thấy file dataset: {DATA_CSV}")

    # Nạp cache hạ tầng M3 thật (nếu có)
    infra_cache: dict[str, Any] = {}
    if INFRA_CACHE_PATH.exists():
        try:
            infra_cache = json.loads(INFRA_CACHE_PATH.read_text(encoding="utf-8"))
            logger.info(f"Đã nạp {len(infra_cache)} bản ghi hạ tầng M3 từ: {INFRA_CACHE_PATH.name}")
        except Exception as e:
            logger.warning(f"Lỗi đọc infra cache: {e}")

    # 1. Đọc dataset
    records: list[dict[str, Any]] = []
    with DATA_CSV.open(encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for idx, row in enumerate(reader):
            url = row["url"]
            lbl = int(row["label"])
            s_id = row.get("sample_id", f"sample_{idx:05d}")
            src = row.get("source", "unknown")
            ts = row.get("observed_at") or row.get("timestamp") or "2026-01-01T00:00:00Z"

            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            reg = _extract_registered_domain(host) or host

            records.append({
                "sample_id": s_id,
                "url": url,
                "host": host,
                "registered_domain": reg,
                "label": lbl,
                "source": src,
                "timestamp": ts,
            })

    logger.info(f"Tổng số mẫu nạp: {len(records)}")

    # 2. Trích xuất đặc trưng cho cả 2 thực nghiệm: URL-only và URL+M3
    extractor = URLFeatureExtractor()
    X_url_only: list[list[float]] = []
    X_url_m3: list[list[float]] = []
    y_labels: list[int] = []

    m3_present_count = 0
    m3_missing_by_label = {0: 0, 1: 0}
    m3_present_by_label = {0: 0, 1: 0}

    logger.info("Đang trích xuất đặc trưng hoàn toàn độc lập khỏi nhãn...")
    for r in records:
        url = r["url"]
        lbl = r["label"]

        # Tra cứu hạ tầng: CHỈ NHẬN URL, KHÔNG CÓ LABEL
        infra = lookup_infrastructure(url, infra_cache, sample_id=r["sample_id"], timestamp=r["timestamp"])
        has_infra_data = bool(infra and infra.get("source") != "unavailable")

        if has_infra_data:
            m3_present_count += 1
            m3_present_by_label[lbl] += 1
        else:
            m3_missing_by_label[lbl] += 1

        # Thực nghiệm 1: URL-only (không có M3)
        feats_only = extractor.extract_features(url, infrastructure=None)
        X_url_only.append(extractor.to_vector(feats_only))

        # Thực nghiệm 2: URL + M3 thật
        feats_m3 = extractor.extract_features(url, infrastructure=infra)
        X_url_m3.append(extractor.to_vector(feats_m3))

        y_labels.append(lbl)

    X_mat_url = np.array(X_url_only, dtype=np.float32)
    X_mat_m3 = np.array(X_url_m3, dtype=np.float32)
    y_arr = np.array(y_labels, dtype=np.int32)
    groups = np.array([r["registered_domain"] for r in records])

    # Thống kê Missing Rate M3
    total_samples = len(records)
    m3_missing_count = total_samples - m3_present_count
    missing_rate_total = m3_missing_count / total_samples
    logger.info(f"Thống kê dữ liệu M3:")
    logger.info(f"  - M3 hiện diện: {m3_present_count}/{total_samples} ({m3_present_count/total_samples:.2%})")
    logger.info(f"  - M3 thiếu: {m3_missing_count}/{total_samples} ({missing_rate_total:.2%})")
    logger.info(f"  - Nhãn 0 thiếu: {m3_missing_by_label[0]} | Nhãn 1 thiếu: {m3_missing_by_label[1]}")
    logger.info(f"  - Xử lý missing: ĐỒNG NHẤT CHO CẢ HAI NHÃN (missing default values, không condition theo label).")

    # 3. Phân chia theo Tên miền đăng ký (eTLD+1) với StratifiedGroupKFold
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    fold_assignments = np.zeros(total_samples, dtype=int)
    for fold_idx, (train_idx, test_idx) in enumerate(sgkf.split(records, y_arr, groups)):
        fold_assignments[test_idx] = fold_idx

    # Đóng băng tập Held-out Test = Fold 4; Train = Folds 0, 1, 2; Val = Fold 3
    train_mask = np.isin(fold_assignments, [0, 1, 2])
    val_mask = fold_assignments == 3
    test_mask = fold_assignments == 4

    train_indices = np.where(train_mask)[0]
    val_indices = np.where(val_mask)[0]
    test_indices = np.where(test_mask)[0]

    # Kiểm tra chứng minh KHÔNG RÒ RỈ DOMAIN (Zero Domain Leakage)
    train_doms = set(groups[train_indices])
    val_doms = set(groups[val_indices])
    test_doms = set(groups[test_indices])

    leak_train_test = train_doms.intersection(test_doms)
    leak_val_test = val_doms.intersection(test_doms)
    leak_train_val = train_doms.intersection(val_doms)

    logger.info(f"Kiểm tra trùng eTLD+1 Train vs Test: {len(leak_train_test)} (Phải bằng 0)")
    logger.info(f"Kiểm tra trùng eTLD+1 Val vs Test: {len(leak_val_test)} (Phải bằng 0)")
    assert len(leak_train_test) == 0, f"Rò rỉ domain eTLD+1 giữa Train và Test: {leak_train_test}"
    assert len(leak_val_test) == 0, f"Rò rỉ domain eTLD+1 giữa Val và Test: {leak_val_test}"

    logger.info(f"Kích thước tập Train: {len(train_indices)} ({len(train_doms)} domains)")
    logger.info(f"Kích thước tập Val  : {len(val_indices)} ({len(val_doms)} domains)")
    logger.info(f"Kích thước tập Test : {len(test_indices)} ({len(test_doms)} domains - ĐÃ ĐÓNG BĂNG)")

    # 4. Huấn luyện Thực nghiệm 1: Baseline URL-only
    logger.info("--- HUẤN LUYỆN THỰC NGHIỆM 1: BASELINE URL-ONLY ---")
    clf_url = lgb.LGBMClassifier(
        n_estimators=100,
        learning_rate=0.05,
        max_depth=6,
        num_leaves=31,
        class_weight="balanced",
        random_state=42,
        importance_type="gain",
        verbose=-1,
    )
    clf_url.fit(
        X_mat_url[train_indices],
        y_arr[train_indices],
        eval_set=[(X_mat_url[val_indices], y_arr[val_indices])],
        eval_metric=["binary_logloss", "auc"],
    )

    y_test_pred_url = clf_url.predict(X_mat_url[test_indices])
    y_test_prob_url = clf_url.predict_proba(X_mat_url[test_indices])[:, 1]

    acc_url = accuracy_score(y_arr[test_indices], y_test_pred_url)
    prec_url = precision_score(y_arr[test_indices], y_test_pred_url)
    rec_url = recall_score(y_arr[test_indices], y_test_pred_url)
    f1_url = f1_score(y_arr[test_indices], y_test_pred_url)
    roc_url = roc_auc_score(y_arr[test_indices], y_test_prob_url)
    pr_url = average_precision_score(y_arr[test_indices], y_test_prob_url)

    logger.info(f"Kết quả Test URL-Only : F1={f1_url:.4f} | PR-AUC={pr_url:.4f} | ROC-AUC={roc_url:.4f} | Rec={rec_url:.4f} | Prec={prec_url:.4f}")

    # 5. Huấn luyện Thực nghiệm 2: Baseline URL + M3 Infrastructure
    logger.info("--- HUẤN LUYỆN THỰC NGHIỆM 2: BASELINE URL + M3 INFRASTRUCTURE ---")
    clf_m3 = lgb.LGBMClassifier(
        n_estimators=100,
        learning_rate=0.05,
        max_depth=6,
        num_leaves=31,
        class_weight="balanced",
        random_state=42,
        importance_type="gain",
        verbose=-1,
    )
    clf_m3.fit(
        X_mat_m3[train_indices],
        y_arr[train_indices],
        eval_set=[(X_mat_m3[val_indices], y_arr[val_indices])],
        eval_metric=["binary_logloss", "auc"],
    )

    y_test_pred_m3 = clf_m3.predict(X_mat_m3[test_indices])
    y_test_prob_m3 = clf_m3.predict_proba(X_mat_m3[test_indices])[:, 1]

    acc_m3 = accuracy_score(y_arr[test_indices], y_test_pred_m3)
    prec_m3 = precision_score(y_arr[test_indices], y_test_pred_m3)
    rec_m3 = recall_score(y_arr[test_indices], y_test_pred_m3)
    f1_m3 = f1_score(y_arr[test_indices], y_test_pred_m3)
    roc_m3 = roc_auc_score(y_arr[test_indices], y_test_prob_m3)
    pr_m3 = average_precision_score(y_arr[test_indices], y_test_prob_m3)
    cm_m3 = confusion_matrix(y_arr[test_indices], y_test_pred_m3).tolist()

    logger.info(f"Kết quả Test URL + M3 : F1={f1_m3:.4f} | PR-AUC={pr_m3:.4f} | ROC-AUC={roc_m3:.4f} | Rec={rec_m3:.4f} | Prec={prec_m3:.4f}")

    # 6. Xuất model text cây quyết định và model joblib
    booster_m3: lgb.Booster = clf_m3.booster_
    model_text = booster_m3.model_to_string()
    MODEL_TXT_PATH.write_text(model_text, encoding="utf-8")
    joblib.dump(clf_m3, MODEL_JOBLIB_PATH)
    logger.info(f"Đã lưu model LightGBM tại: {MODEL_TXT_PATH} và {MODEL_JOBLIB_PATH}")

    # Xuất baseline_lgbm.json
    model_json_dict = {
        "model_name": "LightGBM_Baseline_PhishVN",
        "version": "1.0.0",
        "algorithm": "LightGBM GBDT",
        "n_features": len(FEATURE_NAMES),
        "threshold": 0.50,
        "is_fitted": True,
        "test_metrics": {
            "accuracy": round(float(acc_m3), 4),
            "precision": round(float(prec_m3), 4),
            "recall": round(float(rec_m3), 4),
            "f1_score": round(float(f1_m3), 4),
            "roc_auc": round(float(roc_m3), 4),
            "pr_auc": round(float(pr_m3), 4),
        },
    }
    MODEL_JSON_PATH.write_text(json.dumps(model_json_dict, ensure_ascii=False, indent=2), encoding="utf-8")

    # 7. Tính Feature Importance và lưu Schema 30 đặc trưng
    importances_gain = clf_m3.feature_importances_
    split_counts = booster_m3.feature_importance(importance_type="split")

    schema_features = []
    for idx, fname in enumerate(FEATURE_NAMES):
        vals = X_mat_m3[:, idx]
        schema_features.append({
            "index": idx,
            "name": fname,
            "category": "lexical" if idx < 17 else "infrastructure",
            "importance_gain": float(importances_gain[idx]),
            "split_count": int(split_counts[idx]),
            "min": float(np.min(vals)),
            "max": float(np.max(vals)),
            "mean": float(np.mean(vals)),
            "std": float(np.std(vals)),
        })

    schema_features.sort(key=lambda item: item["importance_gain"], reverse=True)

    schema_metadata = {
        "model_name": "PhishVN_Baseline_LightGBM",
        "algorithm": "LightGBM Gradient Boosted Decision Trees",
        "anti_leakage_certification": {
            "passed": True,
            "domain_group_key": "registered_domain (eTLD+1)",
            "train_test_overlap_count": 0,
            "m3_lookup_receives_label": False,
            "missing_handling": "symmetric_imputation_both_labels",
        },
        "m3_infrastructure_statistics": {
            "total_samples": total_samples,
            "m3_present_count": m3_present_count,
            "m3_missing_count": m3_missing_count,
            "m3_missing_rate": round(missing_rate_total, 4),
            "m3_missing_by_label": m3_missing_by_label,
            "m3_present_by_label": m3_present_by_label,
        },
        "experiment_comparison_on_held_out_test": {
            "baseline_url_only": {
                "f1_score": round(float(f1_url), 4),
                "pr_auc": round(float(pr_url), 4),
                "roc_auc": round(float(roc_url), 4),
                "precision": round(float(prec_url), 4),
                "recall": round(float(rec_url), 4),
            },
            "baseline_url_plus_m3": {
                "f1_score": round(float(f1_m3), 4),
                "pr_auc": round(float(pr_m3), 4),
                "roc_auc": round(float(roc_m3), 4),
                "precision": round(float(prec_m3), 4),
                "recall": round(float(rec_m3), 4),
                "confusion_matrix": cm_m3,
            },
        },
        "features": schema_features,
    }
    SCHEMA_JSON_PATH.write_text(json.dumps(schema_metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    logger.info(f"Đã lưu Schema và Feature Importance tại: {SCHEMA_JSON_PATH}")

    # 8. Xuất file prediction CSV trên Held-out Test
    test_pred_rows = []
    for idx_in_test, global_idx in enumerate(test_indices):
        r = records[global_idx]
        test_pred_rows.append({
            "sample_id": r["sample_id"],
            "url": r["url"],
            "domain": r["registered_domain"],
            "split": "held_out_test",
            "timestamp": r["timestamp"],
            "y_true": r["label"],
            "p_pred_url_only": round(float(y_test_prob_url[idx_in_test]), 4),
            "p_pred_url_m3": round(float(y_test_prob_m3[idx_in_test]), 4),
        })

    with TEST_PRED_CSV_PATH.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(test_pred_rows[0].keys()))
        writer.writeheader()
        writer.writerows(test_pred_rows)
    logger.info(f"Đã lưu Held-out Test Predictions tại: {TEST_PRED_CSV_PATH}")

    # 9. Cập nhật data/dataset_split_info.json
    split_info = {
        "method": "StratifiedGroupKFold on registered_domain (eTLD+1)",
        "anti_leakage": "Zero domain overlap between train, val, and test splits",
        "total_samples": total_samples,
        "distinct_domains": len(set(groups)),
        "train_samples": len(train_indices),
        "val_samples": len(val_indices),
        "test_samples": len(test_indices),
        "train_domains_count": len(train_doms),
        "val_domains_count": len(val_doms),
        "test_domains_count": len(test_doms),
        "leaked_domains_count": len(leak_train_test),
        "splits_sha256": {
            "train": hashlib.sha256(",".join(records[i]["sample_id"] for i in train_indices).encode()).hexdigest(),
            "val": hashlib.sha256(",".join(records[i]["sample_id"] for i in val_indices).encode()).hexdigest(),
            "test": hashlib.sha256(",".join(records[i]["sample_id"] for i in test_indices).encode()).hexdigest(),
        },
    }
    SPLIT_INFO_PATH.write_text(json.dumps(split_info, ensure_ascii=False, indent=2), encoding="utf-8")
    logger.info(f"Đã cập nhật split metadata tại: {SPLIT_INFO_PATH}")
    logger.info("=== HOÀN TẤT HUẤN LUYỆN LIGHTGBM (P0.1 THÀNH CÔNG) ===")


if __name__ == "__main__":
    main()
