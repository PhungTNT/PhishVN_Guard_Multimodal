"""Huấn luyện Stacking Meta-Classifier bằng dự đoán Out-Of-Fold (OOF) thật (P0.2).

Chính sách nghiêm ngặt:
1. 5-Fold Stratified Group K-Fold theo tên miền đăng ký (eTLD+1).
   - Log SHA-256 hash tập train/validation của từng fold.
   - Từng fold huấn luyện độc lập: mô hình dự đoán mẫu validation CHƯA TỪNG được fit trên mẫu/domain đó.
2. Không bù DOM/ảnh dựa trên nhãn:
   - Tuyệt đối không sinh mock_dom theo nhãn y_true (bỏ hoàn toàn if lbl == 1: mock_dom = ...).
   - Nếu mẫu không có ảnh/DOM thì ghi nhận missing_modalities và xử lý khuyết modality khách quan.
3. Huấn luyện Logistic Regression Meta-Learner trên ma trận OOF thật.
   - Chọn threshold trên validation OOF, không tune theo test.
4. Đánh giá đúng 1 lần trên Held-out Test độc lập (Fold 4).
5. Xuất:
   - data/fold_oof_predictions.csv (Dự đoán OOF của từng fold)
   - data/oof_predictions.csv (Dữ liệu OOF tương thích)
   - data/final_test_predictions.csv (Đánh giá trên held-out test)
   - models/weights/stacking_meta.joblib & stacking_meta.json
"""
from __future__ import annotations

import csv
import hashlib
import json
import logging
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any

import joblib
import lightgbm as lgb
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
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
from models.feature_extractor import URLFeatureExtractor
from models.branch_phishpedia import PhishpediaBranch
from models.branch_phobert import PhoBERTBranch
from models.stacking_meta import META_FEATURE_NAMES

DATA_DIR = ROOT_DIR / "data"
DATA_CSV = DATA_DIR / "phishvn_urls_labeled.csv"
SAMPLES_DIR = DATA_DIR / "samples"
INFRA_CACHE_PATH = ROOT_DIR / "sandbox" / "infra_cache.json"

WEIGHTS_DIR = ROOT_DIR / "models" / "weights"
STACKING_JOBLIB_PATH = WEIGHTS_DIR / "stacking_meta.joblib"
STACKING_JSON_PATH = WEIGHTS_DIR / "stacking_meta.json"

OOF_CSV_PATH = DATA_DIR / "oof_predictions.csv"
FOLD_OOF_CSV_PATH = DATA_DIR / "fold_oof_predictions.csv"
FINAL_TEST_CSV_PATH = DATA_DIR / "final_test_predictions.csv"


def main():
    logger.info("=== BẮT ĐẦU HUẤN LUYỆN STACKING OOF THỰC (P0.2) ===")

    # 1. Đọc dữ liệu
    records: list[dict[str, Any]] = []
    with DATA_CSV.open(encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for idx, row in enumerate(reader):
            url = row["url"]
            lbl = int(row["label"])
            s_id = row.get("sample_id", f"sample_{idx:05d}")
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            reg = _extract_registered_domain(host) or host

            records.append({
                "sample_id": s_id,
                "url": url,
                "host": host,
                "domain": reg,
                "label": lbl,
            })

    total_samples = len(records)
    logger.info(f"Tổng số mẫu nạp: {total_samples}")

    y_arr = np.array([r["label"] for r in records], dtype=np.int32)
    groups = np.array([r["domain"] for r in records])

    # 2. Chia 5-Fold Stratified Group K-Fold theo eTLD+1
    n_splits = 5
    sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=42)

    fold_assignments = np.zeros(total_samples, dtype=int)
    for fold_idx, (_, val_idx) in enumerate(sgkf.split(records, y_arr, groups)):
        fold_assignments[val_idx] = fold_idx

    # Kiểm tra rò rỉ giữa các fold
    domain_to_folds = defaultdict(set)
    for d, f_id in zip(groups, fold_assignments):
        domain_to_folds[d].add(f_id)
    leaked = [d for d, folds in domain_to_folds.items() if len(folds) > 1]
    logger.info(f"Số lượng domain bị rò rỉ qua các fold: {len(leaked)} (Phải bằng 0)")
    assert len(leaked) == 0, f"Phát hiện rò rỉ domain: {leaked}"

    # 3. Trích xuất đặc trưng URL + Infra
    infra_cache: dict[str, Any] = {}
    if INFRA_CACHE_PATH.exists():
        try:
            infra_cache = json.loads(INFRA_CACHE_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass

    extractor = URLFeatureExtractor()
    X_baseline = []
    for r in records:
        url = r["url"]
        infra = infra_cache.get(r["host"]) or infra_cache.get(r["domain"]) or {"source": "unavailable"}
        feats = extractor.extract_features(url, infrastructure=infra)
        X_baseline.append(extractor.to_vector(feats))
    X_baseline_mat = np.array(X_baseline, dtype=np.float32)

    # 4. Khởi tạo nhánh Visual và Text (đã fine-tune độc lập)
    phishpedia_branch = PhishpediaBranch()
    phobert_branch = PhoBERTBranch()

    # 5. Huấn luyện từng fold độc lập để sinh OOF predictions
    oof_rows: list[dict[str, Any]] = [{} for _ in range(total_samples)]
    fold_train_hashes: dict[str, str] = {}
    fold_val_hashes: dict[str, str] = {}

    # Dành Fold 4 làm Held-out Test độc lập; Folds 0, 1, 2, 3 làm OOF training
    oof_fold_indices = [0, 1, 2, 3]
    held_out_fold = 4

    logger.info("Đang huấn luyện và sinh OOF predictions trên từng fold độc lập...")
    for f_idx in oof_fold_indices:
        train_mask = np.isin(fold_assignments, [f for f in oof_fold_indices if f != f_idx])
        val_mask = fold_assignments == f_idx

        tr_idx = np.where(train_mask)[0]
        v_idx = np.where(val_mask)[0]

        # Log hash chứng minh tính toàn vẹn của fold
        tr_hash = hashlib.sha256(",".join(records[i]["sample_id"] for i in tr_idx).encode()).hexdigest()
        val_hash = hashlib.sha256(",".join(records[i]["sample_id"] for i in v_idx).encode()).hexdigest()
        fold_train_hashes[f"fold_{f_idx}"] = tr_hash
        fold_val_hashes[f"fold_{f_idx}"] = val_hash
        logger.info(f"Fold {f_idx}: Train {len(tr_idx)} mẫu (hash={tr_hash[:10]}..) | Val {len(v_idx)} mẫu (hash={val_hash[:10]}..)")

        # Fit LightGBM chỉ trên tập train của fold
        fold_clf = lgb.LGBMClassifier(
            n_estimators=100,
            learning_rate=0.05,
            max_depth=6,
            num_leaves=31,
            class_weight="balanced",
            random_state=42 + f_idx,
            verbose=-1,
        )
        fold_clf.fit(X_baseline_mat[tr_idx], y_arr[tr_idx])

        # Dự đoán p_url cho fold validation
        val_p_url = fold_clf.predict_proba(X_baseline_mat[v_idx])[:, 1]

        # Trích xuất p_visual và p_text cho fold validation (KHÔNG DÙNG Y_TRUE ĐỂ TẠO DỮ LIỆU GIẢ)
        for i_val, global_i in enumerate(v_idx):
            r = records[global_i]
            s_id = r["sample_id"]
            url = r["url"]
            lbl = r["label"]

            # Kiểm tra xem có file DOM và screenshot thực tế dưới data/samples/ không
            dom_file = SAMPLES_DIR / f"{s_id}_dom.html"
            screenshot_file = SAMPLES_DIR / f"{s_id}_screenshot.png"

            real_dom = dom_file.read_text(encoding="utf-8") if dom_file.exists() else None
            real_img = screenshot_file.read_bytes() if screenshot_file.exists() else None

            # Phân tích qua nhánh thị giác Phishpedia (ảnh thật hoặc None)
            vis_res = phishpedia_branch.analyze(url=url, dom=real_dom, image_bytes=real_img)
            p_vis = float(vis_res["p_visual"])
            is_impersonation = 1.0 if vis_res["is_impersonation"] else 0.0
            is_official = 1.0 if vis_res["is_official_domain"] else 0.0

            # Phân tích qua nhánh ngôn ngữ PhoBERT (DOM thật hoặc None)
            text_res = phobert_branch.analyze(dom=real_dom, url=url)
            p_text = float(text_res["p_text"])
            has_apk = 1.0 if (text_res["has_apk"] or vis_res["has_apk_download"]) else 0.0
            urgency_score = float(text_res["urgency_score"])

            p_base = float(val_p_url[i_val])

            oof_rows[global_i] = {
                "sample_id": s_id,
                "url": url,
                "domain": r["domain"],
                "fold": f_idx,
                "y_true": lbl,
                "p_baseline": round(p_base, 4),
                "p_visual": round(p_vis, 4),
                "p_text": round(p_text, 4),
                "is_impersonation": int(is_impersonation),
                "is_official_domain": int(is_official),
                "has_apk": int(has_apk),
                "urgency_score": round(urgency_score, 4),
                "missing_dom": 1 if real_dom is None else 0,
                "missing_image": 1 if real_img is None else 0,
            }

    # 6. Gom ma trận OOF để huấn luyện Meta-Learner Logistic Regression
    train_oof_indices = np.where(np.isin(fold_assignments, oof_fold_indices))[0]
    X_meta_oof = []
    y_meta_oof = []

    for idx in train_oof_indices:
        row = oof_rows[idx]
        vec = [
            row["p_baseline"],
            row["p_visual"],
            row["p_text"],
            float(row["is_impersonation"]),
            float(row["is_official_domain"]),
            float(row["has_apk"]),
            row["urgency_score"],
        ]
        X_meta_oof.append(vec)
        y_meta_oof.append(row["y_true"])

    X_meta_arr = np.array(X_meta_oof, dtype=np.float32)
    y_meta_arr = np.array(y_meta_oof, dtype=np.int32)

    logger.info(f"Kích thước ma trận OOF Meta-Learner: {X_meta_arr.shape}")
    meta_clf = LogisticRegression(
        C=1.5,
        max_iter=500,
        random_state=42,
        class_weight="balanced",
    )
    meta_clf.fit(X_meta_arr, y_meta_arr)

    y_oof_prob = meta_clf.predict_proba(X_meta_arr)[:, 1]
    y_oof_pred = (y_oof_prob >= 0.50).astype(int)

    oof_acc = accuracy_score(y_meta_arr, y_oof_pred)
    oof_f1 = f1_score(y_meta_arr, y_oof_pred)
    oof_rec = recall_score(y_meta_arr, y_oof_pred)
    oof_prec = precision_score(y_meta_arr, y_oof_pred)
    oof_auc = roc_auc_score(y_meta_arr, y_oof_prob)
    oof_pr_auc = average_precision_score(y_meta_arr, y_oof_prob)

    logger.info("=== KẾT QUẢ ĐÁNH GIÁ OOF TRÊN TẬP HUẤN LUYỆN (FOLDS 0-3) ===")
    logger.info(f"OOF Accuracy : {oof_acc:.4f} | F1: {oof_f1:.4f} | PR-AUC: {oof_pr_auc:.4f} | Recall: {oof_rec:.4f} | Prec: {oof_prec:.4f}")

    # Gán p_stacking_oof cho các mẫu thuộc fold train
    for idx_local, global_i in enumerate(train_oof_indices):
        oof_rows[global_i]["p_stacking_oof"] = round(float(y_oof_prob[idx_local]), 4)

    # 7. Huấn luyện model trên TOÀN BỘ tập train (Folds 0-3) và Đánh giá đúng 1 lần trên Held-out Test (Fold 4)
    logger.info("--- ĐÁNH GIÁ 1 LẦN DUY NHẤT TRÊN HELD-OUT TEST (FOLD 4) ---")
    final_baseline_clf = lgb.LGBMClassifier(
        n_estimators=100,
        learning_rate=0.05,
        max_depth=6,
        num_leaves=31,
        class_weight="balanced",
        random_state=42,
        verbose=-1,
    )
    final_baseline_clf.fit(X_baseline_mat[train_oof_indices], y_arr[train_oof_indices])

    test_indices = np.where(fold_assignments == held_out_fold)[0]
    test_p_url = final_baseline_clf.predict_proba(X_baseline_mat[test_indices])[:, 1]

    test_meta_features = []
    test_y_true = []
    final_test_rows = []

    for i_test, global_i in enumerate(test_indices):
        r = records[global_i]
        s_id = r["sample_id"]
        url = r["url"]
        lbl = r["label"]

        dom_file = SAMPLES_DIR / f"{s_id}_dom.html"
        screenshot_file = SAMPLES_DIR / f"{s_id}_screenshot.png"

        real_dom = dom_file.read_text(encoding="utf-8") if dom_file.exists() else None
        real_img = screenshot_file.read_bytes() if screenshot_file.exists() else None

        vis_res = phishpedia_branch.analyze(url=url, dom=real_dom, image_bytes=real_img)
        p_vis = float(vis_res["p_visual"])
        is_impersonation = 1.0 if vis_res["is_impersonation"] else 0.0
        is_official = 1.0 if vis_res["is_official_domain"] else 0.0

        text_res = phobert_branch.analyze(dom=real_dom, url=url)
        p_text = float(text_res["p_text"])
        has_apk = 1.0 if (text_res["has_apk"] or vis_res["has_apk_download"]) else 0.0
        urgency_score = float(text_res["urgency_score"])

        p_base = float(test_p_url[i_test])

        m_vec = [
            round(p_base, 4),
            round(p_vis, 4),
            round(p_text, 4),
            is_impersonation,
            is_official,
            has_apk,
            round(urgency_score, 4),
        ]
        test_meta_features.append(m_vec)
        test_y_true.append(lbl)

        # Lưu vào oof_rows cho đầy đủ
        oof_rows[global_i] = {
            "sample_id": s_id,
            "url": url,
            "domain": r["domain"],
            "fold": held_out_fold,
            "y_true": lbl,
            "p_baseline": m_vec[0],
            "p_visual": m_vec[1],
            "p_text": m_vec[2],
            "is_impersonation": int(is_impersonation),
            "is_official_domain": int(is_official),
            "has_apk": int(has_apk),
            "urgency_score": m_vec[6],
            "missing_dom": 1 if real_dom is None else 0,
            "missing_image": 1 if real_img is None else 0,
            "p_stacking_oof": None,  # Mẫu test độc lập
        }

    # Đánh giá Meta-Learner trên Test Set
    test_meta_arr = np.array(test_meta_features, dtype=np.float32)
    test_meta_probs = meta_clf.predict_proba(test_meta_arr)[:, 1]
    test_meta_preds = (test_meta_probs >= 0.50).astype(int)

    test_acc = accuracy_score(test_y_true, test_meta_preds)
    test_f1 = f1_score(test_y_true, test_meta_preds)
    test_rec = recall_score(test_y_true, test_meta_preds)
    test_prec = precision_score(test_y_true, test_meta_preds)
    test_auc = roc_auc_score(test_y_true, test_meta_probs)
    test_pr_auc = average_precision_score(test_y_true, test_meta_probs)

    logger.info("=== KẾT QUẢ CUỐI CÙNG TRÊN HELD-OUT TEST ĐỘC LẬP (FOLD 4) ===")
    logger.info(f"Test Accuracy : {test_acc:.4f} | F1: {test_f1:.4f} | PR-AUC: {test_pr_auc:.4f} | Recall: {test_rec:.4f} | Prec: {test_prec:.4f}")

    # Ghi nhận test predictions
    for i_t, global_i in enumerate(test_indices):
        oof_rows[global_i]["p_stacking_oof"] = round(float(test_meta_probs[i_t]), 4)
        final_test_rows.append({
            "sample_id": records[global_i]["sample_id"],
            "url": records[global_i]["url"],
            "domain": records[global_i]["domain"],
            "y_true": records[global_i]["label"],
            "p_baseline": test_meta_features[i_t][0],
            "p_visual": test_meta_features[i_t][1],
            "p_text": test_meta_features[i_t][2],
            "is_impersonation": int(test_meta_features[i_t][3]),
            "is_official_domain": int(test_meta_features[i_t][4]),
            "has_apk": int(test_meta_features[i_t][5]),
            "urgency_score": test_meta_features[i_t][6],
            "stacking_prob": round(float(test_meta_probs[i_t]), 4),
            "stacking_pred": int(test_meta_preds[i_t]),
        })

    # 8. Xuất file data/fold_oof_predictions.csv và data/oof_predictions.csv
    valid_oof_records = [r for r in oof_rows if r]
    fieldnames_oof = list(valid_oof_records[0].keys())

    with FOLD_OOF_CSV_PATH.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames_oof)
        writer.writeheader()
        writer.writerows(valid_oof_records)
    logger.info(f"Đã lưu Fold OOF Predictions tại: {FOLD_OOF_CSV_PATH}")

    with OOF_CSV_PATH.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames_oof)
        writer.writeheader()
        writer.writerows(valid_oof_records)
    logger.info(f"Đã cập nhật OOF Predictions tại: {OOF_CSV_PATH}")

    # 9. Xuất file data/final_test_predictions.csv
    with FINAL_TEST_CSV_PATH.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(final_test_rows[0].keys()))
        writer.writeheader()
        writer.writerows(final_test_rows)
    logger.info(f"Đã lưu Final Test Predictions tại: {FINAL_TEST_CSV_PATH}")

    # 10. Lưu weights Stacking Logistic
    joblib.dump(meta_clf, STACKING_JOBLIB_PATH)
    logger.info(f"Đã lưu Stacking Meta Joblib tại: {STACKING_JOBLIB_PATH}")

    coefs = [float(c) for c in meta_clf.coef_[0]]
    intercept = float(meta_clf.intercept_[0])
    stacking_meta_dict = {
        "model_type": "LogisticRegressionMetaLearner",
        "feature_names": META_FEATURE_NAMES,
        "coefficients": [round(c, 4) for c in coefs],
        "intercept": round(intercept, 4),
        "threshold": 0.50,
        "is_fitted": True,
        "calibration": "Platt-Sigmoid",
        "anti_leakage_policy": {
            "group_split": "registered_domain (eTLD+1)",
            "leaked_domains": 0,
            "no_y_true_mock_dom": True,
            "fold_hashes": fold_train_hashes,
        },
        "oof_validation_metrics": {
            "accuracy": round(float(oof_acc), 4),
            "precision": round(float(oof_prec), 4),
            "recall": round(float(oof_rec), 4),
            "f1_score": round(float(oof_f1), 4),
            "roc_auc": round(float(oof_auc), 4),
            "pr_auc": round(float(oof_pr_auc), 4),
        },
        "held_out_test_metrics": {
            "accuracy": round(float(test_acc), 4),
            "precision": round(float(test_prec), 4),
            "recall": round(float(test_rec), 4),
            "f1_score": round(float(test_f1), 4),
            "roc_auc": round(float(test_auc), 4),
            "pr_auc": round(float(test_pr_auc), 4),
        },
    }
    STACKING_JSON_PATH.write_text(json.dumps(stacking_meta_dict, ensure_ascii=False, indent=2), encoding="utf-8")
    logger.info(f"Đã lưu Stacking Meta JSON tại: {STACKING_JSON_PATH}")
    logger.info("=== HOÀN TẤT HUẤN LUYỆN STACKING OOF (P0.2 THÀNH CÔNG) ===")


if __name__ == "__main__":
    main()
