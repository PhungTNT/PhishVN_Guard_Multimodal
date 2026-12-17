"""
Step 2: Complete Experiment E4 (RQ3 — Cloaking Measurement Report) on the 301 P1 vs P2
pairs in m2_viphish_mm_dataset/cloaking_URL_LEVEL.csv.
Outputs:
  - e4_cloaking_summary.json
  - e4_cloaking_breakdown.png
Appends Section 3 (E4 Cloaking Measurement) to M2_HANDOVER_REPORT.md.
"""
from __future__ import annotations

import csv
import json
import statistics
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

M2_ROOT = Path(__file__).resolve().parent


def main() -> None:
    cpath = M2_ROOT / "cloaking_URL_LEVEL.csv"
    with open(cpath, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    by_class = {"phishing": [], "benign": []}
    for r in rows:
        lbl = "phishing" if int(r["label"]) == 1 else "benign"
        by_class[lbl].append(r)

    def summarize_group(group: list[dict]) -> dict:
        n = len(group)
        if n == 0:
            return {"count": 0}
        cloaked = [r for r in group if str(r["is_cloaked"]).lower() == "true"]
        mech = Counter()
        dom_sims = []
        vis_sims = []
        for r in group:
            try:
                dom_sims.append(float(r["dom_sim_p1_p2"]))
            except Exception:
                pass
            try:
                if r["visual_sim_p1_p2"] != "":
                    vis_sims.append(float(r["visual_sim_p1_p2"]))
            except Exception:
                pass
            if str(r["is_cloaked"]).lower() == "true":
                for part in (r.get("cloaking_reason") or "").split(";"):
                    key = part.split("(")[0].strip()
                    if key:
                        mech[key] += 1
        return {
            "count": n,
            "cloaked_count": len(cloaked),
            "cloaking_rate_pct": round(len(cloaked) / n * 100.0, 2),
            "p1_blocked_or_failed": mech.get("p1_blocked_or_failed", 0),
            "login_form_only_in_p2": mech.get("login_form_only_in_p2", 0),
            "low_dom_sim": mech.get("low_dom_sim", 0),
            "low_visual_sim": mech.get("low_visual_sim", 0),
            "mean_dom_sim_p1_p2": round(statistics.mean(dom_sims), 4) if dom_sims else None,
            "mean_visual_sim_p1_p2": round(statistics.mean(vis_sims), 4) if vis_sims else None,
        }

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "experiment": "E4_RQ3_Cloaking_Measurement_P1_vs_P2",
        "total_pairs_evaluated": len(rows),
        "overall_cloaked_count": sum(1 for r in rows if str(r["is_cloaked"]).lower() == "true"),
        "overall_cloaking_rate_pct": round(sum(1 for r in rows if str(r["is_cloaked"]).lower() == "true") / max(len(rows), 1) * 100.0, 2),
        "phishing": summarize_group(by_class["phishing"]),
        "benign": summarize_group(by_class["benign"]),
    }

    (M2_ROOT / "e4_cloaking_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    # Generate publication-quality chart (English labels)
    fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.6), dpi=160)

    # Subplot 1: Cloaking Rate (%) Phishing vs Benign
    p_s = summary["phishing"]
    b_s = summary["benign"]
    labels = [f"Phishing\n(n={p_s['count']})", f"Benign\n(n={b_s['count']})"]
    rates = [p_s["cloaking_rate_pct"], b_s["cloaking_rate_pct"]]
    colors = ["#d9534f", "#5cb85c"]
    bars = axes[0].bar(labels, rates, color=colors, width=0.5, edgecolor="#222222", linewidth=0.8)
    axes[0].set_title("E4 (RQ3): Cloaking / Evasion Rate (P1 Bot vs P2 VN Desktop)", fontsize=10.5, fontweight="bold")
    axes[0].set_ylabel("Cloaking Rate (%)")
    axes[0].set_ylim(0, max(rates + [25]) * 1.25)
    axes[0].grid(axis="y", linestyle="--", alpha=0.4)
    for bar, val, cnt in zip(bars, rates, [p_s["cloaked_count"], b_s["cloaked_count"]]):
        axes[0].text(bar.get_x() + bar.get_width() / 2, val + 0.8, f"{val:.1f}%\n({cnt} URLs)", ha="center", va="bottom", fontsize=9.5, fontweight="bold")

    # Subplot 2: Cloaking Mechanisms Breakdown
    mechs = ["P1 Blocked /\nFailed", "Low DOM\nSimilarity", "Low Visual\nSimilarity", "Login Form\nOnly in P2"]
    p_vals = [p_s["p1_blocked_or_failed"], p_s["low_dom_sim"], p_s["low_visual_sim"], p_s["login_form_only_in_p2"]]
    b_vals = [b_s["p1_blocked_or_failed"], b_s["low_dom_sim"], b_s["low_visual_sim"], b_s["login_form_only_in_p2"]]
    x = list(range(len(mechs)))
    w = 0.36
    axes[1].bar([i - w / 2 for i in x], p_vals, width=w, label="Phishing", color="#d9534f", edgecolor="#222222", linewidth=0.7)
    axes[1].bar([i + w / 2 for i in x], b_vals, width=w, label="Benign", color="#5cb85c", edgecolor="#222222", linewidth=0.7)
    axes[1].set_xticks(x)
    axes[1].set_xticklabels(mechs, fontsize=8.8)
    axes[1].set_title("Cloaking Mechanism Breakdown (P1 vs P2)", fontsize=10.5, fontweight="bold")
    axes[1].set_ylabel("Detected URL Count")
    axes[1].grid(axis="y", linestyle="--", alpha=0.4)
    axes[1].legend(frameon=True)

    plt.tight_layout()
    chart_path = M2_ROOT / "e4_cloaking_breakdown.png"
    plt.savefig(chart_path)
    plt.close(fig)

    # Append E4 section to M2_HANDOVER_REPORT.md
    rpt_path = M2_ROOT / "M2_HANDOVER_REPORT.md"
    sec3 = [
        "",
        "## 3. Experiment E4 (RQ3) — Cloaking & Evasion Measurement (P1 Bot vs P2 VN Desktop)",
        "",
        "| Class | Evaluated Pairs | Cloaked URLs | Cloaking Rate | P1 Blocked/Failed | Low DOM Sim | Low Visual Sim | Login Form Only in P2 | Mean DOM Sim | Mean Visual Sim |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| **Phishing** | {p_s['count']} | **{p_s['cloaked_count']}** | **{p_s['cloaking_rate_pct']:.2f}%** | {p_s['p1_blocked_or_failed']} | {p_s['low_dom_sim']} | {p_s['low_visual_sim']} | {p_s['login_form_only_in_p2']} | {p_s['mean_dom_sim_p1_p2']} | {p_s['mean_visual_sim_p1_p2']} |",
        f"| **Benign** | {b_s['count']} | **{b_s['cloaked_count']}** | **{b_s['cloaking_rate_pct']:.2f}%** | {b_s['p1_blocked_or_failed']} | {b_s['low_dom_sim']} | {b_s['low_visual_sim']} | {b_s['login_form_only_in_p2']} | {b_s['mean_dom_sim_p1_p2']} | {b_s['mean_visual_sim_p1_p2']} |",
        "",
        "Chart saved at `e4_cloaking_breakdown.png`.",
    ]
    existing = rpt_path.read_text(encoding="utf-8")
    if "## 3. Experiment E4" not in existing:
        rpt_path.write_text(existing + "\n".join(sec3) + "\n", encoding="utf-8")

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"[OK] Step 2 complete: e4_cloaking_summary.json & {chart_path.name}")


if __name__ == "__main__":
    main()
