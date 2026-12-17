"""
evaluation/eval_viphish_mm_3000.py
Fresh Colab/Local evaluation module for:
  1. E3 (RQ2): M3 Infrastructure Ablation on Thuy Linh's 2,935 active Vietnamese domains.
  2. E4-Full (RQ3): M4 Multimodal Inference on 301 P1 vs P2 Cloaking Pairs (ViPhish-MM 3000).
  3. E5-Full: ViPhish-MM 3,001 Live Post-2025 Holdout across 3 scientific slices:
       - Full 3,001 URLs (1,001 Phishing + 2,000 Benign)
       - VN-Context Slice (465 VN Phishing + 2,000 VN Benign)
       - Novel-Only Slice (0% domain overlap vs M4 training domains)

All outputs (JSON, CSV, PNG, MD) are 100% English and saved to evaluation/results/.
"""
from __future__ import annotations

import csv
import json
import math
import time
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.metrics import (
    average_precision_score,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import StratifiedGroupKFold

ROOT_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT_DIR / "evaluation" / "results"
M2_DIR = ROOT_DIR / "m2_viphish_mm_dataset"
M3_DIR = ROOT_DIR / "m3_infrastructure_dataset"


def _fpr_at_recall(y_true: np.ndarray, y_score: np.ndarray, target_recall: float = 0.90) -> float:
    fpr, tpr, _ = roc_curve(y_true, y_score)
    idx = np.where(tpr >= target_recall)[0]
    return float(fpr[idx[0]]) if len(idx) > 0 else 1.0


def _compute_slice_metrics(y_true: list[int], y_score: list[float], threshold: float = 0.50) -> dict:
    yt = np.asarray(y_true, dtype=int)
    ys = np.asarray(y_score, dtype=float)
    yp = (ys >= threshold).astype(int)
    n_pos = int(yt.sum())
    n_neg = int((yt == 0).sum())
    if n_pos == 0 or n_neg == 0:
        return {"n": len(yt), "n_phishing": n_pos, "n_benign": n_neg}
    fp = int(((yp == 1) & (yt == 0)).sum())
    tn = int(((yp == 0) & (yt == 0)).sum())
    return {
        "n": int(len(yt)),
        "n_phishing": n_pos,
        "n_benign": n_neg,
        "precision": round(float(precision_score(yt, yp, zero_division=0)), 4),
        "recall": round(float(recall_score(yt, yp, zero_division=0)), 4),
        "f1": round(float(f1_score(yt, yp, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(yt, ys)), 4),
        "roc_auc": round(float(roc_auc_score(yt, ys)), 4),
        "fpr_at_0_50": round(float(fp / max(fp + tn, 1)), 4),
        "fpr_at_90_recall": round(_fpr_at_recall(yt, ys, 0.90), 4),
    }


def run_e3_m3_ablation() -> dict | None:
    """Re-run E3 (RQ2) M3 Infrastructure Ablation freshly on Linh's 2,935 active domains."""
    mat_path = M3_DIR / "active_domains_model_matrix_30.csv"
    full_path = M3_DIR / "active_domains_full_features.csv"
    if not (mat_path.exists() and full_path.exists()):
        print("[WARN] E3 skipped: m3_infrastructure_dataset matrices not found.")
        return None

    print("\n--- Running E3 (RQ2): M3 Infrastructure Ablation on 2,935 Active VN Domains ---")
    df_mat = pd.read_csv(mat_path)
    df_full = pd.read_csv(full_path)[["sample_id", "label", "domain"]]
    df = df_mat.merge(df_full, on="sample_id", how="inner")

    y = (df["label"].astype(str).str.lower().isin(["phishing", "1"])).astype(int).values
    groups = df["domain"].astype(str).str.lower().values
    feat_cols = [c for c in df_mat.columns if c != "sample_id"]
    url_cols = feat_cols[:17]
    all_cols = feat_cols[:30]

    sgkf = StratifiedGroupKFold(n_splits=5)
    splits = list(sgkf.split(df, y, groups))
    train_idx, test_idx = splits[-1]  # Held-out Fold 4 (0% domain overlap)

    def eval_cols(cols: list[str]) -> tuple[dict, np.ndarray]:
        X_tr = df.iloc[train_idx][cols].fillna(-1).values
        X_te = df.iloc[test_idx][cols].fillna(-1).values
        clf = LGBMClassifier(
            n_estimators=250, learning_rate=0.05, num_leaves=31,
            class_weight="balanced", random_state=42, verbose=-1,
        )
        clf.fit(X_tr, y[train_idx])
        probs = clf.predict_proba(X_te)[:, 1]
        return _compute_slice_metrics(y[test_idx].tolist(), probs.tolist()), probs

    m_url, p_url = eval_cols(url_cols)
    m_full, p_full = eval_cols(all_cols)

    # Paired bootstrap 95% CI on F1 & PR-AUC deltas
    rng = np.random.default_rng(42)
    y_te = y[test_idx]
    d_f1, d_pr = [], []
    n_te = len(y_te)
    for _ in range(500):
        idx = rng.integers(0, n_te, size=n_te)
        if len(np.unique(y_te[idx])) < 2:
            continue
        f1_a = f1_score(y_te[idx], (p_url[idx] >= 0.5).astype(int), zero_division=0)
        f1_b = f1_score(y_te[idx], (p_full[idx] >= 0.5).astype(int), zero_division=0)
        pr_a = average_precision_score(y_te[idx], p_url[idx])
        pr_b = average_precision_score(y_te[idx], p_full[idx])
        d_f1.append(f1_b - f1_a)
        d_pr.append(pr_b - pr_a)

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "experiment": "E3_RQ2_M3_Infrastructure_Ablation",
        "dataset": "m3_infrastructure_dataset/active_domains_model_matrix_30.csv",
        "total_active_domains": int(len(df)),
        "heldout_test_size": int(len(test_idx)),
        "domain_leakage_pct": 0.0,
        "url_only_17_features": m_url,
        "url_plus_m3_30_features": m_full,
        "delta_url_plus_m3_minus_url_only": {
            "f1_gain": round(m_full["f1"] - m_url["f1"], 4),
            "f1_gain_95ci": [round(float(np.percentile(d_f1, 2.5)), 4), round(float(np.percentile(d_f1, 97.5)), 4)],
            "pr_auc_gain": round(m_full["pr_auc"] - m_url["pr_auc"], 4),
            "pr_auc_gain_95ci": [round(float(np.percentile(d_pr, 2.5)), 4), round(float(np.percentile(d_pr, 97.5)), 4)],
            "fpr_at_90_recall_reduction": round(m_url["fpr_at_90_recall"] - m_full["fpr_at_90_recall"], 4),
        },
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = RESULTS_DIR / "e3_m3_ablation_report.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[OK] E3 complete: URL-Only F1={m_url['f1']:.4f} -> URL+M3 F1={m_full['f1']:.4f} (+{report['delta_url_plus_m3_minus_url_only']['f1_gain']:.4f})")
    return report


def run_viphish_mm_3000_eval() -> tuple[dict | None, dict | None]:
    """Run M4 MultimodalPipeline on m2_viphish_mm_dataset (E4-Full Cloaking + E5-Full 3,001 Holdout)."""
    mf_path = M2_DIR / "manifest_p1_p4.csv"
    tr_path = M2_DIR / "transformer_inputs.jsonl"
    clk_path = M2_DIR / "cloaking_URL_LEVEL.csv"

    if not (mf_path.exists() and tr_path.exists()):
        print("[WARN] ViPhish-MM 3000 evaluation skipped: m2_viphish_mm_dataset not found.")
        return None, None

    print("\n--- Running E4-Full & E5-Full on m2_viphish_mm_dataset (3,001 Live URLs) ---")
    from models.trained_pipeline import load_models

    pipeline = load_models()
    infra_cache_path = ROOT_DIR / "sandbox" / "infra_cache.json"
    infra_domains = {}
    if infra_cache_path.exists():
        raw_ic = json.loads(infra_cache_path.read_text(encoding="utf-8"))
        infra_domains = raw_ic.get("domains", raw_ic)

    # Load transformer_inputs.jsonl (contains extracted DOM text for all 3,562 captures)
    tr_by_sid: dict[str, dict] = {}
    for line in tr_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        tr_by_sid[rec["sample_id"]] = rec

    with open(mf_path, encoding="utf-8") as f:
        mf_rows = list(csv.DictReader(f))

    p2_rows = [r for r in mf_rows if r["profile"] == "P2"]
    p1_by_base = {r["base_sample_id"]: r for r in mf_rows if r["profile"] == "P1"}

    def infer_row(r: dict) -> dict:
        sid = r["sample_id"]
        tr = tr_by_sid.get(sid, {})
        dom_text = tr.get("text", "")
        png_path = M2_DIR / r["screenshot_path"]
        img_bytes = png_path.read_bytes() if png_path.exists() else None
        dom_host = (r.get("domain") or "").lower()
        inf = infra_domains.get(dom_host)
        t0 = time.perf_counter()
        res = pipeline.predict_multimodal(
            url=r["url"],
            dom=dom_text,
            image_bytes=img_bytes,
            infrastructure=inf,
        )
        lat_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "p_final": float(res.get("risk_score", 0.0)),
            "p_base": float(res.get("p_url", 0.0)),
            "p_text": float(res.get("p_text") if res.get("p_text") is not None else 0.05),
            "p_visual": float(res.get("p_visual") if res.get("p_visual") is not None else 0.05),
            "used_image": img_bytes is not None,
            "latency_ms": round(lat_ms, 2),
        }

    # --- 1. E5-Full: All 3,001 live P2 URLs ---
    preds_3001 = []
    img_used_cnt = 0
    t_start = time.perf_counter()
    for i, r in enumerate(p2_rows, 1):
        out = infer_row(r)
        if out["used_image"]:
            img_used_cnt += 1
        preds_3001.append({
            "base_sample_id": r["base_sample_id"],
            "url": r["url"],
            "domain": r["domain"],
            "label": int(r["label"]),
            "source": r.get("source", ""),
            "target_brand": r.get("target_brand", ""),
            "tier": r.get("tier", ""),
            "is_vn_context": str(r.get("is_vn_context", "False")).lower() == "true",
            "is_novel_vs_m4_train": str(r.get("is_novel_vs_m4_train", "True")).lower() == "true",
            **out,
        })
        if i % 500 == 0 or i == len(p2_rows):
            elapsed = time.perf_counter() - t_start
            print(f"  [E5-Full Progress] {i}/{len(p2_rows)} URLs evaluated ({elapsed:.1f}s)")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    pred_csv = RESULTS_DIR / "e5_viphish_mm_3000_predictions.csv"
    with open(pred_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(preds_3001[0].keys()))
        w.writeheader()
        w.writerows(preds_3001)

    def eval_subset(sub: list[dict]) -> dict:
        yt = [x["label"] for x in sub]
        return {
            "baseline_url_m3": _compute_slice_metrics(yt, [x["p_base"] for x in sub]),
            "phobert_dom_only": _compute_slice_metrics(yt, [x["p_text"] for x in sub]),
            "multimodal_stacking": _compute_slice_metrics(yt, [x["p_final"] for x in sub]),
        }

    vn_sub = [x for x in preds_3001 if x["is_vn_context"]]
    novel_sub = [x for x in preds_3001 if x["is_novel_vs_m4_train"]]

    e5_report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "experiment": "E5_Full_ViPhish_MM_3001_Live_Holdout",
        "dataset": "m2_viphish_mm_dataset",
        "screenshots_available_count": img_used_cnt,
        "evaluation_mode": "Full Multimodal (URL+M3 + PhoBERT + Phishpedia)" if img_used_cnt > 0 else "Compact Colab Mode (URL+M3 + PhoBERT DOM)",
        "mean_latency_ms": round(float(np.mean([x["latency_ms"] for x in preds_3001])), 2),
        "slices": {
            "full_3001_urls": eval_subset(preds_3001),
            "vn_context_slice": eval_subset(vn_sub),
            "novel_only_0pct_train_overlap": eval_subset(novel_sub),
        },
    }
    (RESULTS_DIR / "e5_viphish_mm_3000_report.json").write_text(json.dumps(e5_report, indent=2, ensure_ascii=False), encoding="utf-8")

    # Plot PR & ROC curves for ViPhish-MM 3001 (Full & VN-Context)
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8), dpi=160)
    for label_txt, sub, color, ls in [
        (f"Full 3,001 - Multimodal", preds_3001, "#d9534f", "-"),
        (f"Full 3,001 - URL+M3 Baseline", preds_3001, "#5bc0de", "--"),
        (f"VN-Context ({len(vn_sub)}) - Multimodal", vn_sub, "#2e7d32", "-"),
    ]:
        yt = np.array([x["label"] for x in sub])
        ys = np.array([x["p_base"] if "Baseline" in label_txt else x["p_final"] for x in sub])
        prec, rec, _ = precision_recall_curve(yt, ys)
        ap = average_precision_score(yt, ys)
        fpr, tpr, _ = roc_curve(yt, ys)
        auc = roc_auc_score(yt, ys)
        axes[0].plot(rec, prec, label=f"{label_txt} (AP={ap:.3f})", color=color, linestyle=ls, linewidth=2)
        axes[1].plot(fpr, tpr, label=f"{label_txt} (AUC={auc:.3f})", color=color, linestyle=ls, linewidth=2)

    axes[0].set_title("ViPhish-MM 3,001 Holdout: Precision-Recall Curve", fontweight="bold")
    axes[0].set_xlabel("Recall")
    axes[0].set_ylabel("Precision")
    axes[0].grid(True, linestyle="--", alpha=0.4)
    axes[0].legend(fontsize=8.5, loc="lower left")

    axes[1].plot([0, 1], [0, 1], "k:", alpha=0.5)
    axes[1].set_title("ViPhish-MM 3,001 Holdout: ROC Curve", fontweight="bold")
    axes[1].set_xlabel("False Positive Rate")
    axes[1].set_ylabel("True Positive Rate")
    axes[1].grid(True, linestyle="--", alpha=0.4)
    axes[1].legend(fontsize=8.5, loc="lower right")

    plt.tight_layout()
    plt.savefig(RESULTS_DIR / "pr_roc_viphish_mm_3000.png")
    plt.close(fig)

    # --- 2. E4-Full: M4 Inference on 301 P1 vs P2 Cloaking Pairs ---
    e4_report = None
    if clk_path.exists():
        with open(clk_path, encoding="utf-8") as f:
            clk_rows = list(csv.DictReader(f))
        p2_pred_map = {x["base_sample_id"]: x for x in preds_3001}
        e4_preds = []
        for cr in clk_rows:
            bid = cr["base_sample_id"]
            p2_out = p2_pred_map.get(bid)
            if not p2_out:
                continue
            p1_row = p1_by_base.get(bid)
            p1_out = infer_row(p1_row) if p1_row else None
            e4_preds.append({
                "base_sample_id": bid,
                "url": cr["url"],
                "label": int(cr["label"]),
                "is_cloaked": str(cr["is_cloaked"]).lower() == "true",
                "cloaking_reason": cr.get("cloaking_reason", ""),
                "p2_score": p2_out["p_final"],
                "p2_pred": int(p2_out["p_final"] >= 0.5),
                "p1_available": p1_out is not None,
                "p1_score": p1_out["p_final"] if p1_out else None,
                "p1_pred": int(p1_out["p_final"] >= 0.5) if p1_out else None,
                "score_shift_p2_minus_p1": round(p2_out["p_final"] - p1_out["p_final"], 4) if p1_out else None,
            })

        e4_csv = RESULTS_DIR / "e4_m4_cloaking_predictions.csv"
        if e4_preds:
            with open(e4_csv, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=list(e4_preds[0].keys()))
                w.writeheader()
                w.writerows(e4_preds)

            phish_clk = [x for x in e4_preds if x["label"] == 1 and x["is_cloaked"]]
            phish_non = [x for x in e4_preds if x["label"] == 1 and not x["is_cloaked"]]
            p2_rec_clk = sum(x["p2_pred"] == 1 for x in phish_clk) / max(len(phish_clk), 1)
            p1_rec_clk = sum((x["p1_pred"] == 1) for x in phish_clk if x["p1_available"]) / max(len(phish_clk), 1)
            p2_rec_non = sum(x["p2_pred"] == 1 for x in phish_non) / max(len(phish_non), 1)

            e4_report = {
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "experiment": "E4_Full_RQ3_M4_Cloaking_Impact_301_Pairs",
                "total_pairs": len(e4_preds),
                "phishing_cloaked_count": len(phish_clk),
                "phishing_non_cloaked_count": len(phish_non),
                "recall_on_cloaked_phishing_p1_bot": round(p1_rec_clk, 4),
                "recall_on_cloaked_phishing_p2_vn_desktop": round(p2_rec_clk, 4),
                "recall_gain_p2_over_p1_on_cloaked": round(p2_rec_clk - p1_rec_clk, 4),
                "recall_on_non_cloaked_phishing_p2": round(p2_rec_non, 4),
            }
            (RESULTS_DIR / "e4_m4_cloaking_report.json").write_text(json.dumps(e4_report, indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"[OK] E4-Full complete: Cloaked Phishing Recall P1={p1_rec_clk:.3f} -> P2={p2_rec_clk:.3f} (+{p2_rec_clk - p1_rec_clk:.3f})")

    full_mm = e5_report["slices"]["full_3001_urls"]["multimodal_stacking"]
    vn_mm = e5_report["slices"]["vn_context_slice"]["multimodal_stacking"]
    print(f"[OK] E5-Full complete: Full 3,001 F1={full_mm['f1']:.4f} (PR-AUC={full_mm['pr_auc']:.4f}) | VN-Slice F1={vn_mm['f1']:.4f} (PR-AUC={vn_mm['pr_auc']:.4f})")
    return e5_report, e4_report


def run_all_viphish_experiments() -> dict:
    e3 = run_e3_m3_ablation()
    e5_full, e4_full = run_viphish_mm_3000_eval()
    return {"e3": e3, "e4_full": e4_full, "e5_full": e5_full}


if __name__ == "__main__":
    run_all_viphish_experiments()
