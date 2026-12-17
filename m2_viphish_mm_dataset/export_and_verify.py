"""
M2_localtest/export_and_verify.py
Exports all live captures in M2_localtest/captures/ into exact M4-ready handover files:
  - M2_localtest/transformer_inputs.jsonl
  - M2_localtest/manifest_p1_p4.csv
  - M2_localtest/cloaking_URL_LEVEL.csv
  - M2_localtest/annotation_review_sheet.csv
  - M2_localtest/provenance.json
  - M2_localtest/annotation_kappa_report.json (when --compute-kappa is run after 2-annotator review)
"""
from __future__ import annotations

import argparse
import csv
import json
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from PIL import Image

M2_ROOT = Path(__file__).resolve().parent
CAPTURES_DIR = M2_ROOT / "captures"
CAPTURES_V2_DIR = M2_ROOT / "captures_v2"
STATE_JSONL = M2_ROOT / "crawl_state.jsonl"


def resolve_sample_dir(sid: str) -> tuple[Path | None, str]:
    v2 = CAPTURES_V2_DIR / sid[:2] / sid
    if v2.exists():
        return v2, f"captures_v2/{sid[:2]}/{sid}"
    v1 = CAPTURES_DIR / sid
    if v1.exists():
        return v1, f"captures/{sid}"
    return None, ""


def token_jaccard(a: str, b: str) -> float:
    sa = set((a or "").lower().split())
    sb = set((b or "").lower().split())
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return round(len(sa & sb) / len(sa | sb), 4)


def image_similarity(path_a: Path, path_b: Path) -> float | None:
    if not path_a.exists() or not path_b.exists():
        return None
    try:
        va = list(Image.open(path_a).convert("L").resize((32, 32)).tobytes())
        vb = list(Image.open(path_b).convert("L").resize((32, 32)).tobytes())
        dot = sum(x * y for x, y in zip(va, vb))
        na = math.sqrt(sum(x * x for x in va))
        nb = math.sqrt(sum(y * y for y in vb))
        if na == 0 or nb == 0:
            return 0.0
        return round(dot / (na * nb), 4)
    except Exception:
        return None


def compute_cohens_kappa(y1: list[int], y2: list[int]) -> float:
    n = len(y1)
    if n == 0:
        return 0.0
    agree = sum(1 for a, b in zip(y1, y2) if a == b)
    po = agree / n
    c1 = Counter(y1)
    c2 = Counter(y2)
    pe = sum((c1[k] / n) * (c2[k] / n) for k in set(c1) | set(c2))
    if pe >= 1.0:
        return 1.0
    return round((po - pe) / (1.0 - pe), 4)


def export_dataset() -> None:
    if not STATE_JSONL.exists():
        raise FileNotFoundError(f"Missing {STATE_JSONL}. Run crawl_m2_local.py first.")

    # Deduplicate state records by sample_id (keep latest)
    state_by_id: dict[str, dict] = {}
    with open(STATE_JSONL, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                if rec.get("sample_id"):
                    state_by_id[rec["sample_id"]] = rec
            except Exception:
                continue

    transformer_rows: list[dict] = []
    manifest_rows: list[dict] = []
    cloaking_rows: list[dict] = []
    review_rows: list[dict] = []

    live_urls_by_label = Counter()
    profiles_count = Counter()
    missing_files = 0

    for sid, st in sorted(state_by_id.items()):
        if st.get("p2_status") != "success":
            continue
        sample_dir, rel_sample_dir = resolve_sample_dir(sid)
        if sample_dir is None:
            missing_files += 1
            continue

        label = int(st["label"])
        label_str = "phishing" if label == 1 else "benign"
        live_urls_by_label[label_str] += 1

        profile_metas: dict[str, dict] = {}
        for prof in ("P2", "P1", "P3", "P4"):
            pdir = sample_dir / prof
            mpath = pdir / "metadata.json"
            dpath = pdir / "DOM.html"
            spath = pdir / "screenshot.png"
            if not (mpath.exists() and dpath.exists() and spath.exists()):
                continue
            meta = json.loads(mpath.read_text(encoding="utf-8", errors="replace"))
            if meta.get("status") != "success":
                continue
            profile_metas[prof] = meta
            profiles_count[prof] += 1

            tf = meta.get("text_features") or {}
            tier = "tier_1" if (tf.get("has_login_form") or st.get("target_brand_hint")) else "tier_2"
            combined_text = " ".join(
                filter(None, [tf.get("title_text", ""), tf.get("visible_text", ""), tf.get("form_meta_text", "")])
            ).strip()

            rel_dom = f"{rel_sample_dir}/{prof}/DOM.html"
            rel_png = f"{rel_sample_dir}/{prof}/screenshot.png"
            rel_meta = f"{rel_sample_dir}/{prof}/metadata.json"

            tr_rec = {
                "sample_id": f"{sid}_{prof}",
                "base_sample_id": sid,
                "profile": prof,
                "profile_name": meta.get("profile_name", prof),
                "url": st["url"],
                "final_url": meta.get("final_url", st["url"]),
                "registered_domain_group": st.get("registered_domain", st.get("domain", "")),
                "split": "holdout_post_2025",
                "label": label,
                "label_str": label_str,
                "target_brand": st.get("target_brand_hint", ""),
                "tier": tier,
                "collected_at": meta.get("observed_at", st.get("observed_at", "")),
                "text": combined_text[:4000],
                "title_text": tf.get("title_text", ""),
                "visible_text": tf.get("visible_text", "")[:3500],
                "form_meta_text": tf.get("form_meta_text", ""),
                "dom_path": rel_dom,
                "png_path": rel_png,
                "screenshot_path": rel_png,
                "metadata_path": rel_meta,
                "supervised_training_eligible": True,
            }
            transformer_rows.append(tr_rec)

            manifest_rows.append({
                "sample_id": f"{sid}_{prof}",
                "base_sample_id": sid,
                "profile": prof,
                "label": label,
                "label_str": label_str,
                "url": st["url"],
                "final_url": meta.get("final_url", st["url"]),
                "domain": st.get("domain", ""),
                "registered_domain": st.get("registered_domain", ""),
                "target_brand": st.get("target_brand_hint", ""),
                "tier": tier,
                "collected_at": meta.get("observed_at", ""),
                "http_status": meta.get("http_status", ""),
                "dom_bytes": meta.get("dom_bytes", 0),
                "has_login_form": tf.get("has_login_form", False),
                "dom_path": rel_dom,
                "screenshot_path": rel_png,
                "source": st.get("source", ""),
                "is_novel_vs_m4_train": st.get("is_novel_vs_m4_train", "True"),
            })

        # Add P2 sample to 2-annotator review sheet
        if "P2" in profile_metas:
            p2m = profile_metas["P2"]
            tf2 = p2m.get("text_features") or {}
            review_rows.append({
                "base_sample_id": sid,
                "url": st["url"],
                "auto_label": label,
                "target_brand_hint": st.get("target_brand_hint", ""),
                "title_text": (tf2.get("title_text", "") or "")[:120],
                "screenshot_path": f"{rel_sample_dir}/P2/screenshot.png",
                "annotator_1_label": "",
                "annotator_2_label": "",
                "adjudicated_label": "",
            })

        # Build cloaking comparison if P1 and P2 both exist (or P1 attempted)
        p1_meta_path = sample_dir / "P1" / "metadata.json"
        if "P2" in profile_metas and p1_meta_path.exists():
            p1m = json.loads(p1_meta_path.read_text(encoding="utf-8", errors="replace"))
            p2m = profile_metas["P2"]
            p1_ok = p1m.get("status") == "success"
            p1_text = (p1m.get("text_features") or {}).get("visible_text", "")
            p2_text = (p2m.get("text_features") or {}).get("visible_text", "")
            dom_sim = token_jaccard(p1_text, p2_text) if p1_ok else 0.0
            vis_sim = image_similarity(
                sample_dir / "P1" / "screenshot.png",
                sample_dir / "P2" / "screenshot.png",
            ) if p1_ok else 0.0
            has_form_p1 = bool((p1m.get("text_features") or {}).get("has_login_form", False))
            has_form_p2 = bool((p2m.get("text_features") or {}).get("has_login_form", False))

            reasons = []
            if not p1_ok:
                reasons.append("p1_blocked_or_failed")
            if has_form_p2 and not has_form_p1:
                reasons.append("login_form_only_in_p2")
            if p1_ok and dom_sim < 0.45:
                reasons.append(f"low_dom_sim({dom_sim})")
            if p1_ok and vis_sim is not None and vis_sim < 0.75:
                reasons.append(f"low_visual_sim({vis_sim})")

            cloaking_rows.append({
                "base_sample_id": sid,
                "url": st["url"],
                "label": label,
                "p1_status": p1m.get("status"),
                "p2_status": p2m.get("status"),
                "p1_http_status": p1m.get("http_status", ""),
                "p2_http_status": p2m.get("http_status", ""),
                "dom_sim_p1_p2": dom_sim,
                "visual_sim_p1_p2": vis_sim if vis_sim is not None else "",
                "has_login_form_p1": has_form_p1,
                "has_login_form_p2": has_form_p2,
                "is_cloaked": len(reasons) > 0,
                "cloaking_reason": ";".join(reasons),
            })

    # Write transformer_inputs.jsonl
    with open(M2_ROOT / "transformer_inputs.jsonl", "w", encoding="utf-8") as f:
        for row in transformer_rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    # Write manifest_p1_p4.csv
    if manifest_rows:
        with open(M2_ROOT / "manifest_p1_p4.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(manifest_rows[0].keys()))
            w.writeheader()
            w.writerows(manifest_rows)

    # Write cloaking_URL_LEVEL.csv
    cloaking_fields = [
        "base_sample_id", "url", "label", "p1_status", "p2_status",
        "p1_http_status", "p2_http_status", "dom_sim_p1_p2", "visual_sim_p1_p2",
        "has_login_form_p1", "has_login_form_p2", "is_cloaked", "cloaking_reason",
    ]
    with open(M2_ROOT / "cloaking_URL_LEVEL.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cloaking_fields)
        w.writeheader()
        w.writerows(cloaking_rows)

    # Merge annotation_review_sheet.csv (preserve existing human annotations, append new samples)
    rev_path = M2_ROOT / "annotation_review_sheet.csv"
    if review_rows:
        existing_ann: dict[str, dict] = {}
        if rev_path.exists():
            with open(rev_path, encoding="utf-8-sig") as f:
                for er in csv.DictReader(f):
                    bsid = er.get("base_sample_id")
                    if bsid:
                        existing_ann[bsid] = er
        merged_review = []
        for rr in review_rows:
            old = existing_ann.get(rr["base_sample_id"])
            if old:
                rr["annotator_1_label"] = old.get("annotator_1_label", "")
                rr["annotator_2_label"] = old.get("annotator_2_label", "")
                rr["adjudicated_label"] = old.get("adjudicated_label", "")
            merged_review.append(rr)
        with open(rev_path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(merged_review[0].keys()))
            w.writeheader()
            w.writerows(merged_review)

    novel_p2 = sum(1 for r in manifest_rows if r["profile"] == "P2" and str(r.get("is_novel_vs_m4_train", "True")).lower() == "true")
    provenance = {
        "dataset_name": "ViPhish-MM_LocalM2",
        "exported_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_unique_live_urls": sum(live_urls_by_label.values()),
        "phishing_unique_urls": live_urls_by_label["phishing"],
        "benign_unique_urls": live_urls_by_label["benign"],
        "novel_urls_vs_m4_train": novel_p2,
        "total_profile_captures": len(transformer_rows),
        "captures_by_profile": dict(profiles_count),
        "cloaking_pairs_evaluated": len(cloaking_rows),
        "cloaking_detected_count": sum(1 for r in cloaking_rows if r["is_cloaked"]),
        "missing_file_anomalies": missing_files,
        "target_3000_met": (live_urls_by_label["phishing"] >= 1000 and live_urls_by_label["benign"] >= 2000),
    }
    (M2_ROOT / "provenance.json").write_text(json.dumps(provenance, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(provenance, indent=2, ensure_ascii=False))


def compute_kappa_report() -> None:
    rev_path = M2_ROOT / "annotation_review_sheet.csv"
    if not rev_path.exists():
        raise FileNotFoundError(f"Missing {rev_path}")
    y1, y2 = [], []
    adjudicated = 0
    with open(rev_path, encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            a1 = (r.get("annotator_1_label") or "").strip()
            a2 = (r.get("annotator_2_label") or "").strip()
            if a1 in {"0", "1"} and a2 in {"0", "1"}:
                y1.append(int(a1))
                y2.append(int(a2))
                if a1 != a2:
                    adjudicated += 1
    kappa = compute_cohens_kappa(y1, y2)
    report = {
        "computed_at_utc": datetime.now(timezone.utc).isoformat(),
        "double_annotated_count": len(y1),
        "disagreement_adjudicated_count": adjudicated,
        "cohens_kappa": kappa,
        "meets_proposal_threshold_0_80": kappa >= 0.80,
    }
    out = M2_ROOT / "annotation_kappa_report.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


def main() -> None:
    parser = argparse.ArgumentParser(description="Export and verify M2_localtest dataset for M4")
    parser.add_argument("--compute-kappa", action="store_true", help="Compute Cohen's Kappa from annotation_review_sheet.csv")
    args = parser.parse_args()
    export_dataset()
    if args.compute_kappa:
        compute_kappa_report()


if __name__ == "__main__":
    main()
