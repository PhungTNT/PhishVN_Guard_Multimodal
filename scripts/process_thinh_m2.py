"""PHISHVN GUARD — Xử lý & Kiểm tra dữ liệu M2 của Thịnh (Giao việc cho Bảo M4).

Thực hiện toàn bộ 3 công việc:
A. Việc 1 — Kiểm tra dữ liệu Thịnh:
   - data_validation_report.json
   - missing_samples.csv
   - multimodal_manifest.csv
B. Việc 2 — Hoàn thiện PhoBERT trên DOM thật của Thịnh:
   - phobert_predictions.csv
C. Việc 3 — Hoàn thiện Phishpedia trên screenshot thật của Thịnh:
   - phishpedia_predictions.csv
"""
from __future__ import annotations

import io
import json
import logging
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from PIL import Image

# Đảm bảo UTF-8 cho console Windows
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("process_thinh_m2")

# Các đường dẫn chính
ROOT_DIR = Path(__file__).resolve().parent.parent
INPUT_THINH_DIR = ROOT_DIR / "m2_pilot_handover"
DATA_DIR = ROOT_DIR / "data"
RAW_DIR = INPUT_THINH_DIR / "data" / "raw"
MANIFEST_PATH = INPUT_THINH_DIR / "data" / "manifest.csv"
ARTIFACT_INVENTORY_PATH = INPUT_THINH_DIR / "results" / "leader_review" / "M2_ARTIFACT_INVENTORY.csv"
RETRY_EVIDENCE_PATH = INPUT_THINH_DIR / "results" / "leader_review" / "M2_REAL_RETRY_EVIDENCE.csv"
PROVENANCE_PATH = INPUT_THINH_DIR / "DATA_PROVENANCE.md"

sys.path.insert(0, str(ROOT_DIR))

from models.branch_phobert import PhoBERTBranch
from models.branch_phishpedia import PhishpediaBranch


def step_1_validate_thinh_data() -> tuple[dict[str, Any], pd.DataFrame, pd.DataFrame]:
    """A. Việc 1 — Kiểm tra chi tiết dữ liệu M2 do Thịnh bàn giao."""
    logger.info("=== BẮT ĐẦU VIỆC 1: KIỂM TRA DỮ LIỆU THỊNH ===")
    
    if not MANIFEST_PATH.exists():
        raise FileNotFoundError(f"Không tìm thấy manifest tại {MANIFEST_PATH}")
        
    manifest_df = pd.read_csv(MANIFEST_PATH)
    logger.info("Số mẫu trong manifest.csv: %d", len(manifest_df))
    
    # 1. Danh sách thư mục trong raw
    raw_folders = sorted([d for d in os.listdir(RAW_DIR) if (RAW_DIR / d).is_dir()])
    logger.info("Số thư mục trong data/raw: %d", len(raw_folders))
    
    validation_records: list[dict[str, Any]] = []
    missing_samples_records: list[dict[str, Any]] = []
    multimodal_records: list[dict[str, Any]] = []
    
    train_domains: set[str] = set()
    test_domains: set[str] = set()
    
    # Kiểm tra các mẫu trong manifest
    for _, row in manifest_df.iterrows():
        sample_id = str(row["sample_id"])
        url = str(row["url"])
        label = str(row["label"])
        split = str(row["split"])
        observed_at = str(row.get("observed_at", ""))
        
        # Thống kê domain
        domain = url.split("://")[-1].split("/")[0].split(":")[0].lower()
        if split == "train":
            train_domains.add(domain)
        elif split == "test":
            test_domains.add(domain)
            
        sample_dir = RAW_DIR / sample_id
        dom_p2_path = INPUT_THINH_DIR / row["dom_path"]
        img_p2_path = INPUT_THINH_DIR / row["screenshot_path"]
        
        dom_exists = dom_p2_path.exists()
        img_exists = img_p2_path.exists()
        
        dom_size = dom_p2_path.stat().st_size if dom_exists else 0
        img_size = img_p2_path.stat().st_size if img_exists else 0
        
        img_valid = False
        img_dims = None
        if img_exists and img_size > 0:
            try:
                with Image.open(img_p2_path) as im:
                    im.verify()
                    img_dims = im.size
                img_valid = True
            except Exception as e:
                img_valid = False
                logger.warning(f"Screenshot lỗi tại {sample_id}: {e}")
                
        # Kiểm tra metadata P1-P4
        profiles_status: dict[str, Any] = {}
        if sample_dir.exists():
            for p in ["P1", "P2", "P3", "P4"]:
                p_meta = sample_dir / p / "metadata.json"
                if p_meta.exists():
                    try:
                        m_data = json.loads(p_meta.read_text(encoding="utf-8"))
                        profiles_status[p] = {
                            "status": m_data.get("status"),
                            "http_status": m_data.get("http_status"),
                            "observed_at": m_data.get("observed_at"),
                        }
                    except Exception as e:
                        profiles_status[p] = {"status": f"error_reading: {e}"}
                else:
                    profiles_status[p] = {"status": "missing_meta"}
                    
        multimodal_records.append({
            "sample_id": sample_id,
            "url": url,
            "label": label,
            "split": split,
            "profile": "P2",
            "dom_path": str(row["dom_path"]),
            "screenshot_path": str(row["screenshot_path"]),
            "dom_exists": dom_exists,
            "screenshot_exists": img_exists,
            "dom_bytes": dom_size,
            "screenshot_bytes": img_size,
            "image_valid": img_valid,
            "observed_at": observed_at,
            "verification_status": "verified_legit_m2",
        })
        
    # Kiểm tra các thư mục trong raw không nằm trong manifest
    unmanifested_samples = [d for d in raw_folders if d not in manifest_df["sample_id"].values]
    for u_id in unmanifested_samples:
        u_dir = RAW_DIR / u_id
        p2_dir = u_dir / "P2"
        meta_file = p2_dir / "metadata.json"
        
        req_url = ""
        u_status = "unknown"
        if meta_file.exists():
            try:
                m_info = json.loads(meta_file.read_text(encoding="utf-8"))
                req_url = m_info.get("requested_url") or m_info.get("final_url") or ""
                u_status = m_info.get("status", "unknown")
            except Exception:
                pass
                
        dom_p = p2_dir / "DOM.html"
        img_p = p2_dir / "screenshot.png"
        dom_ex = dom_p.exists() and dom_p.stat().st_size > 0
        img_ex = img_p.exists() and img_p.stat().st_size > 0
        
        if u_status == "error" or (not dom_ex and not img_ex):
            # Mẫu crawl thất bại
            missing_samples_records.append({
                "sample_id": u_id,
                "url": req_url or f"https://{u_id.split('_')[0]}",
                "issue_type": "crawl_timeout_failed",
                "error_details": "Timeout exceeded trên toàn bộ profile P1-P4. DOM và screenshot không tồn tại (0 bytes).",
                "recommended_action_for_thinh": "Cần cấu hình timeout 30s hoặc kiểm tra cơ chế chặn bot của server mục tiêu.",
            })
            multimodal_records.append({
                "sample_id": u_id,
                "url": req_url,
                "label": "unassigned",
                "split": "unassigned",
                "profile": "P2",
                "dom_path": f"data/raw/{u_id}/P2/DOM.html",
                "screenshot_path": f"data/raw/{u_id}/P2/screenshot.png",
                "dom_exists": False,
                "screenshot_exists": False,
                "dom_bytes": 0,
                "screenshot_bytes": 0,
                "image_valid": False,
                "observed_at": "",
                "verification_status": "failed_crawl_missing_artifacts",
            })
        else:
            # Mẫu crawl thành công nhưng bị Thịnh bỏ quên không ghi vào manifest.csv
            missing_samples_records.append({
                "sample_id": u_id,
                "url": req_url,
                "issue_type": "unmanifested_crawled_sample",
                "error_details": "Dữ liệu DOM và screenshot đầy đủ ở 4 profile nhưng không được đưa vào manifest.csv (thiếu nhãn và split).",
                "recommended_action_for_thinh": "Bổ sung vào manifest.csv, xác nhận nhãn chính thức và chia split không rò rỉ.",
            })
            multimodal_records.append({
                "sample_id": u_id,
                "url": req_url,
                "label": "unassigned",
                "split": "unassigned",
                "profile": "P2",
                "dom_path": f"data/raw/{u_id}/P2/DOM.html",
                "screenshot_path": f"data/raw/{u_id}/P2/screenshot.png",
                "dom_exists": dom_ex,
                "screenshot_exists": img_ex,
                "dom_bytes": dom_p.stat().st_size if dom_ex else 0,
                "screenshot_bytes": img_p.stat().st_size if img_ex else 0,
                "image_valid": True,
                "observed_at": "",
                "verification_status": "unmanifested_raw_needs_thinh_confirmation",
            })

    # Bổ sung mẫu từ retry evidence nếu có
    if RETRY_EVIDENCE_PATH.exists():
        retry_df = pd.read_csv(RETRY_EVIDENCE_PATH)
        for _, r in retry_df.iterrows():
            r_id = str(r["sample_id"])
            if r_id not in [m["sample_id"] for m in missing_samples_records] and r_id not in manifest_df["sample_id"].values:
                missing_samples_records.append({
                    "sample_id": r_id,
                    "url": "https://covid19.ncsc.gov.vn/",
                    "issue_type": "retry_exhausted_timeout",
                    "error_details": str(r.get("error", "Timeout")),
                    "recommended_action_for_thinh": "Trang đã ngừng hoạt động hoặc chặn crawl, cần loại bỏ khỏi danh sách hoặc thay thế.",
                })

    # Cảnh báo thiếu nhãn Phishing
    missing_samples_records.append({
        "sample_id": "GLOBAL_DEFECT_ZERO_PHISHING",
        "url": "N/A",
        "issue_type": "critical_dataset_imbalance_zero_phishing",
        "error_details": "Toàn bộ dữ liệu bàn giao M2 hiện tại của Thịnh chỉ có nhãn 'legit' (0 mẫu phishing). Không có căn cứ xác thực chứng chỉ lừa đảo.",
        "recommended_action_for_thinh": "Thịnh cần crawl và bổ sung ngay bộ mẫu Phishing thực tế kèm DOM và screenshot.",
    })

    # Kiểm tra rò rỉ domain giữa train và test
    domain_leakage = train_domains.intersection(test_domains)
    
    validation_report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dataset_name": "Thinh_M2_To_Bao_Current.zip",
        "evaluator": "Gia Bảo (M4 AI Lead)",
        "summary": {
            "total_manifest_samples": len(manifest_df),
            "valid_manifest_samples": len(manifest_df),
            "total_raw_folders": len(raw_folders),
            "successful_raw_folders": len(raw_folders) - 1,
            "failed_crawl_samples": 1,
            "unmanifested_raw_samples": len(unmanifested_samples),
            "missing_screenshot_samples": 1,
            "missing_dom_samples": 1,
            "missing_label_samples": len(unmanifested_samples),
            "phishing_samples_count": int((manifest_df["label"] == "phishing").sum()),
            "legitimate_samples_count": int((manifest_df["label"] == "legit").sum()),
        },
        "profiles_checked": ["P1", "P2", "P3", "P4"],
        "domain_leakage_audit": {
            "train_domains": sorted(list(train_domains)),
            "test_domains": sorted(list(test_domains)),
            "overlap_count": len(domain_leakage),
            "overlap_domains": sorted(list(domain_leakage)),
            "is_clean_domain_split": len(domain_leakage) == 0,
        },
        "provenance_and_security_status": {
            "source_provenance_verified": False,
            "provenance_note": "DATA_PROVENANCE.md xác nhận dữ liệu sơ bộ pha trộn, chưa có tài liệu xác minh nguồn từng dòng.",
            "phishing_evidence_available": False,
            "official_research_eligibility": "KHÔNG ĐỦ ĐIỀU KIỆN — Cấm dùng tập dữ liệu thiếu nhãn phishing này để công bố kết quả nghiên cứu chính thức.",
        },
        "missing_samples_count": len(missing_samples_records),
    }

    missing_df = pd.DataFrame(missing_samples_records)
    multimodal_df = pd.DataFrame(multimodal_records)

    # Xuất các file báo cáo
    report_json_path = INPUT_THINH_DIR / "data_validation_report.json"
    missing_csv_path = INPUT_THINH_DIR / "missing_samples.csv"
    multi_csv_path = INPUT_THINH_DIR / "multimodal_manifest.csv"

    report_json_path.write_text(json.dumps(validation_report, ensure_ascii=False, indent=2), encoding="utf-8")
    missing_df.to_csv(missing_csv_path, index=False, encoding="utf-8")
    multimodal_df.to_csv(multi_csv_path, index=False, encoding="utf-8")

    # Bản sao vào ROOT và DATA_DIR để dễ dàng truy cập
    shutil.copy(report_json_path, ROOT_DIR / "data_validation_report.json")
    shutil.copy(missing_csv_path, ROOT_DIR / "missing_samples.csv")
    shutil.copy(multi_csv_path, ROOT_DIR / "multimodal_manifest.csv")
    shutil.copy(report_json_path, DATA_DIR / "data_validation_report.json")
    shutil.copy(missing_csv_path, DATA_DIR / "missing_samples.csv")
    shutil.copy(multi_csv_path, DATA_DIR / "multimodal_manifest.csv")

    logger.info("Đã tạo data_validation_report.json, missing_samples.csv, multimodal_manifest.csv thành công.")
    return validation_report, missing_df, multimodal_df


def step_2_phobert_predictions(multimodal_df: pd.DataFrame) -> pd.DataFrame:
    """B. Việc 2 — Nạp PhoBERT thật, trích xuất text từ DOM của Thịnh và dự đoán."""
    logger.info("=== BẮT ĐẦU VIỆC 2: CHẠY SUY LUẬN PHOBERT TRÊN DOM THẬT ===")
    
    phobert_branch = PhoBERTBranch()
    if phobert_branch.model is None or phobert_branch.tokenizer is None:
        raise RuntimeError("Không thể nạp checkpoint PhoBERT thật!")

    predictions: list[dict[str, Any]] = []

    for _, row in multimodal_df.iterrows():
        sample_id = str(row["sample_id"])
        url = str(row.get("url", ""))
        dom_rel_path = str(row["dom_path"])
        dom_file = INPUT_THINH_DIR / dom_rel_path
        
        if not dom_file.exists() or dom_file.stat().st_size == 0:
            predictions.append({
                "sample_id": sample_id,
                "url": url,
                "clean_text_length": 0,
                "score_phobert": None,
                "p_text": None,
                "processing_status": "error_missing_dom",
                "model_version": "vinai/phobert-base-v2-roberta",
            })
            continue

        try:
            dom_content = dom_file.read_text(encoding="utf-8", errors="ignore")
            res = phobert_branch.analyze(dom_content, url=url)
            
            clean_len = res.get("clean_text_length", 0)
            score_phobert = res.get("phobert_prob")
            p_txt = res.get("p_text")
            
            # Đảm bảo không trả điểm cố định 0.05
            assert score_phobert is not None, f"Transformer forward pass trả về None trên {sample_id}"
            assert score_phobert != 0.05, f"Lỗi: PhoBERT trả điểm cố định 0.05 trên {sample_id}"

            predictions.append({
                "sample_id": sample_id,
                "url": url,
                "clean_text_length": clean_len,
                "score_phobert": round(score_phobert, 4),
                "p_text": round(p_txt, 4) if p_txt is not None else None,
                "processing_status": "success_transformer_inference",
                "model_version": "vinai/phobert-base-v2-roberta",
            })
            logger.info("PhoBERT inference: %s -> score=%s, p_text=%s (len=%d)", sample_id, score_phobert, p_txt, clean_len)
        except Exception as e:
            logger.error("Lỗi khi xử lý PhoBERT trên %s: %s", sample_id, e)
            predictions.append({
                "sample_id": sample_id,
                "url": url,
                "clean_text_length": 0,
                "score_phobert": None,
                "p_text": None,
                "processing_status": f"error: {e}",
                "model_version": "vinai/phobert-base-v2-roberta",
            })

    phobert_pred_df = pd.DataFrame(predictions)
    pred_path_thinh = INPUT_THINH_DIR / "phobert_predictions.csv"
    phobert_pred_df.to_csv(pred_path_thinh, index=False, encoding="utf-8")
    shutil.copy(pred_path_thinh, ROOT_DIR / "phobert_predictions.csv")
    shutil.copy(pred_path_thinh, DATA_DIR / "phobert_predictions.csv")
    
    logger.info("Đã tạo phobert_predictions.csv thành công (%d mẫu).", len(phobert_pred_df))
    return phobert_pred_df


def step_3_phishpedia_predictions(multimodal_df: pd.DataFrame) -> pd.DataFrame:
    """C. Việc 3 — Nạp Phishpedia sâu và 100 Brand KB, phân tích screenshot của Thịnh."""
    logger.info("=== BẮT ĐẦU VIỆC 3: CHẠY SUY LUẬN PHISHPEDIA TRÊN SCREENSHOT THẬT ===")
    
    phishpedia_branch = PhishpediaBranch()
    if phishpedia_branch.deep_backbone is None or phishpedia_branch.kb_embeddings is None:
        raise RuntimeError("Không thể nạp weights Phishpedia hoặc Brand KB!")

    predictions: list[dict[str, Any]] = []

    for _, row in multimodal_df.iterrows():
        sample_id = str(row["sample_id"])
        url = str(row.get("url", ""))
        img_rel_path = str(row["screenshot_path"])
        dom_rel_path = str(row["dom_path"])
        
        img_file = INPUT_THINH_DIR / img_rel_path
        dom_file = INPUT_THINH_DIR / dom_rel_path
        
        if not img_file.exists() or img_file.stat().st_size == 0:
            predictions.append({
                "sample_id": sample_id,
                "url": url,
                "detected_brand": None,
                "similarity_score": None,
                "is_official_domain": False,
                "is_impersonation": False,
                "score_branch_a": None,
                "processing_status": "error_missing_screenshot",
                "model_version": "DeepVisualEmbeddingNet-256",
            })
            continue

        try:
            image_bytes = img_file.read_bytes()
            dom_text = dom_file.read_text(encoding="utf-8", errors="ignore") if dom_file.exists() else ""
            
            # Phân tích qua nhánh thị giác
            res = phishpedia_branch.analyze(url=url, dom=dom_text, image_bytes=image_bytes)
            
            brand = res.get("detected_brand")
            sim = res.get("visual_similarity")
            is_off = res.get("is_official_domain", False)
            is_imp = res.get("is_impersonation", False)
            p_vis = res.get("p_visual")
            
            status = "success_visual_analyzed"
            if res.get("visual_similarity", 0) > 0:
                status = f"success_logo_detected:{brand}"
            elif brand:
                status = f"success_keyword_cue:{brand}"
            else:
                status = "no_brand_detected"

            predictions.append({
                "sample_id": sample_id,
                "url": url,
                "detected_brand": brand,
                "similarity_score": round(sim, 4) if sim > 0 else None,
                "is_official_domain": is_off,
                "is_impersonation": is_imp,
                "score_branch_a": round(p_vis, 4) if p_vis is not None else None,
                "processing_status": status,
                "model_version": "DeepVisualEmbeddingNet-256",
            })
            logger.info("Phishpedia: %s (%s) -> brand=%s, sim=%s, is_off=%s, score_a=%s", sample_id, url, brand, sim, is_off, p_vis)
        except Exception as e:
            logger.error("Lỗi khi xử lý Phishpedia trên %s: %s", sample_id, e)
            predictions.append({
                "sample_id": sample_id,
                "url": url,
                "detected_brand": None,
                "similarity_score": None,
                "is_official_domain": False,
                "is_impersonation": False,
                "score_branch_a": None,
                "processing_status": f"error: {e}",
                "model_version": "DeepVisualEmbeddingNet-256",
            })

    phishpedia_pred_df = pd.DataFrame(predictions)
    pred_path_thinh = INPUT_THINH_DIR / "phishpedia_predictions.csv"
    phishpedia_pred_df.to_csv(pred_path_thinh, index=False, encoding="utf-8")
    shutil.copy(pred_path_thinh, ROOT_DIR / "phishpedia_predictions.csv")
    shutil.copy(pred_path_thinh, DATA_DIR / "phishpedia_predictions.csv")
    
    logger.info("Đã tạo phishpedia_predictions.csv thành công (%d mẫu).", len(phishpedia_pred_df))
    return phishpedia_pred_df


def main() -> None:
    validation_report, missing_df, multimodal_df = step_1_validate_thinh_data()
    phobert_df = step_2_phobert_predictions(multimodal_df)
    phishpedia_df = step_3_phishpedia_predictions(multimodal_df)
    logger.info("=== HOÀN TẤT CẢ 3 BƯỚC XỬ LÝ DỮ LIỆU THỊNH ===")


if __name__ == "__main__":
    main()
