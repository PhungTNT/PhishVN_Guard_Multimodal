"""
m1_ct_monitor/run_e1_e2_experiments.py
Runs Experiments E1 & E2 (RQ1 — Certificate Transparency Early Warning & Blind Spots)
100% offline on collected ViPhish-MM 3,001 + M3 2,935 active VN domain snapshots.

Outputs (100% English):
  - m1_ct_monitor/e1_ct_early_warning_report.json
  - m1_ct_monitor/e2_ct_blindspot_report.json
  - m1_ct_monitor/e1_e2_ct_monitor_analysis.png
  - m1_ct_monitor/M1_CT_REPORT.md
"""
from __future__ import annotations

import csv
import json
import math
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

M1_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = M1_DIR.parent
sys.path.insert(0, str(PROJECT_ROOT))

from m1_ct_monitor.ct_monitor import CTBrandMatcher  # noqa: E402


def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score confidence interval (percentage 0..100)."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    return round(max(0.0, (center - half) * 100.0), 2), round(min(100.0, (center + half) * 100.0), 2)


def parse_iso(ts: str) -> datetime | None:
    s = (ts or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def run_e2_blindspot(matcher: CTBrandMatcher) -> dict:
    # 1. ViPhish-MM 3,001 live Phishing (n=1,001)
    mf_path = PROJECT_ROOT / "m2_viphish_mm_dataset" / "manifest_p1_p4.csv"
    with open(mf_path, encoding="utf-8") as f:
        phish_m2 = [r for r in csv.DictReader(f) if r["profile"] == "P2" and int(r["label"]) == 1]

    vis_m2 = Counter(matcher.classify_ct_visibility(r["url"]) for r in phish_m2)
    n_m2 = len(phish_m2)
    blind_m2 = vis_m2["http_only"] + vis_m2["shared_wildcard_hosting"]

    # Breakdown on VN-Context Phishing slice
    phish_vn = [r for r in phish_m2 if str(r.get("is_vn_context", "")).lower() == "true"]
    vis_vn = Counter(matcher.classify_ct_visibility(r["url"]) for r in phish_vn)
    n_vn = len(phish_vn)
    blind_vn = vis_vn["http_only"] + vis_vn["shared_wildcard_hosting"]

    # 2. Cross-check on M3 913 active VN phishing domains (actual live TLS handshake status!)
    m3_path = PROJECT_ROOT / "m3_infrastructure_dataset" / "active_domains_full_features.csv"
    with open(m3_path, encoding="utf-8-sig") as f:
        phish_m3 = [r for r in csv.DictReader(f) if (r.get("label") or "").lower() in ("phishing", "1")]

    m3_tls_ok = sum(1 for r in phish_m3 if (r.get("snapshot_tls_status") or "").lower() == "success")
    m3_no_tls = len(phish_m3) - m3_tls_ok

    def pack_breakdown(cnt: Counter, n: int, blind: int) -> dict:
        return {
            "total_phishing": n,
            "http_only_count": cnt["http_only"],
            "http_only_pct": round(cnt["http_only"] / max(n, 1) * 100.0, 2),
            "http_only_wilson_95ci": list(wilson_ci(cnt["http_only"], n)),
            "shared_wildcard_hosting_count": cnt["shared_wildcard_hosting"],
            "shared_wildcard_hosting_pct": round(cnt["shared_wildcard_hosting"] / max(n, 1) * 100.0, 2),
            "shared_wildcard_wilson_95ci": list(wilson_ci(cnt["shared_wildcard_hosting"], n)),
            "dedicated_https_observable_count": cnt["dedicated_https"],
            "dedicated_https_observable_pct": round(cnt["dedicated_https"] / max(n, 1) * 100.0, 2),
            "total_ct_blindspot_count": blind,
            "total_ct_blindspot_pct": round(blind / max(n, 1) * 100.0, 2),
            "total_ct_blindspot_wilson_95ci": list(wilson_ci(blind, n)),
        }

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "experiment": "E2_RQ1_CT_Monitor_BlindSpot_Analysis",
        "viphish_mm_1001_live_phishing": pack_breakdown(vis_m2, n_m2, blind_m2),
        "viphish_mm_vn_context_phishing": pack_breakdown(vis_vn, n_vn, blind_vn),
        "m3_913_active_vn_phishing_tls_probe": {
            "total_domains": len(phish_m3),
            "tls_certificate_present_count": m3_tls_ok,
            "tls_certificate_present_pct": round(m3_tls_ok / max(len(phish_m3), 1) * 100.0, 2),
            "no_tls_or_failed_handshake_count": m3_no_tls,
            "no_tls_or_failed_handshake_pct": round(m3_no_tls / max(len(phish_m3), 1) * 100.0, 2),
            "no_tls_wilson_95ci": list(wilson_ci(m3_no_tls, len(phish_m3))),
        },
    }
    (M1_DIR / "e2_ct_blindspot_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def run_e1_early_warning(matcher: CTBrandMatcher) -> tuple[dict, list[float]]:
    m3_path = PROJECT_ROOT / "m3_infrastructure_dataset" / "active_domains_full_features.csv"
    with open(m3_path, encoding="utf-8-sig") as f:
        m3_rows = list(csv.DictReader(f))

    # 1. Lead-time distribution from real TLS cert issuance timestamps on 913 VN phishing domains
    lead_hours: list[float] = []
    ca_counts = Counter()
    cert_under_30d = 0
    cert_under_7d = 0

    for r in m3_rows:
        if (r.get("label") or "").lower() not in ("phishing", "1"):
            continue
        issuer = (r.get("snapshot_tls_issuer_verified") or r.get("snapshot_tls_observed_issuer_unverified") or "").strip()
        if issuer:
            ca_counts[issuer] += 1

        # Compute exact hours between cert issuance (not_before) and snapshot/observation time
        t_cert = parse_iso(r.get("snapshot_tls_not_before_verified") or r.get("snapshot_tls_observed_not_before_unverified") or "")
        t_obs = parse_iso(r.get("snapshot_tls_collected_at") or r.get("observed_at") or "")
        if t_cert and t_obs:
            diff_h = (t_obs - t_cert).total_seconds() / 3600.0
            if diff_h >= 0:
                lead_hours.append(diff_h)
                if diff_h <= 30 * 24:
                    cert_under_30d += 1
                if diff_h <= 7 * 24:
                    cert_under_7d += 1

    arr = np.asarray(lead_hours, dtype=float)
    median_h = float(np.median(arr)) if len(arr) else 0.0
    q25_h = float(np.percentile(arr, 25)) if len(arr) else 0.0
    q75_h = float(np.percentile(arr, 75)) if len(arr) else 0.0
    iqr_h = q75_h - q25_h

    # 95% Bootstrap CI for median lead time (1,000 resamples)
    rng = np.random.default_rng(42)
    boot_meds = [float(np.median(rng.choice(arr, size=len(arr), replace=True))) for _ in range(1000)] if len(arr) else [0.0]
    ci_low, ci_high = float(np.percentile(boot_meds, 2.5)), float(np.percentile(boot_meds, 97.5))

    # 2. Alert Precision & Recall of M1 CTBrandMatcher across combined M2 (3,001) + M3 (2,935) unique domains
    mf_path = PROJECT_ROOT / "m2_viphish_mm_dataset" / "manifest_p1_p4.csv"
    with open(mf_path, encoding="utf-8") as f:
        m2_rows = [r for r in csv.DictReader(f) if r["profile"] == "P2"]

    seen_dom: dict[str, int] = {}
    for r in m2_rows:
        d = (r["domain"] or "").lower().strip(".")
        if d:
            seen_dom[d] = max(seen_dom.get(d, 0), int(r["label"]))
    for r in m3_rows:
        d = (r["domain"] or "").lower().strip(".")
        lbl = 1 if (r.get("label") or "").lower() in ("phishing", "1") else 0
        if d:
            seen_dom[d] = max(seen_dom.get(d, 0), lbl)

    tp = fp = tn = fn = 0
    brand_alerts = Counter()
    for dom, lbl in seen_dom.items():
        res = matcher.match_domain(dom)
        pred = 1 if res["alert"] else 0
        if pred == 1 and lbl == 1:
            tp += 1
            brand_alerts[res["matched_brand"]] += 1
        elif pred == 1 and lbl == 0:
            fp += 1
        elif pred == 0 and lbl == 0:
            tn += 1
        else:
            fn += 1

    precision = tp / max(tp + fp, 1)
    fpr = fp / max(fp + tn, 1)
    recall = tp / max(tp + fn, 1)

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "experiment": "E1_RQ1_CT_Early_Warning_LeadTime_And_Precision",
        "monitored_vn_brands_count": len(matcher.brands),
        "official_domains_allowlisted": len(matcher.official_domains),
        "lead_time_analysis_vn_phishing_certs": {
            "evaluated_phishing_certs_with_timestamps": int(len(arr)),
            "median_lead_time_hours": round(median_h, 2),
            "median_lead_time_days": round(median_h / 24.0, 2),
            "median_lead_time_95ci_hours": [round(ci_low, 2), round(ci_high, 2)],
            "q25_hours": round(q25_h, 2),
            "q75_hours": round(q75_h, 2),
            "iqr_hours": round(iqr_h, 2),
            "hypothesis_median_gt_0_supported": ci_low > 0.0,
            "certs_issued_within_7d_count": cert_under_7d,
            "certs_issued_within_30d_count": cert_under_30d,
            "certs_issued_within_30d_pct": round(cert_under_30d / max(len(arr), 1) * 100.0, 2),
            "top_certificate_authorities": ca_counts.most_common(10),
        },
        "ct_brand_alert_precision_evaluation": {
            "total_unique_domains_evaluated": len(seen_dom),
            "alerts_triggered": tp + fp,
            "true_positives_phishing": tp,
            "false_positives_benign": fp,
            "precision": round(precision, 4),
            "precision_wilson_95ci_pct": list(wilson_ci(tp, tp + fp)),
            "false_positive_rate_on_benign": round(fpr, 4),
            "recall_on_all_phishing_domains": round(recall, 4),
            "top_15_alerted_vn_brands": brand_alerts.most_common(15),
        },
    }
    (M1_DIR / "e1_ct_early_warning_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report, lead_hours


def plot_e1_e2(e1: dict, e2: dict, lead_hours: list[float]) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(12.2, 4.8), dpi=160)

    # Panel 1: E1 Lead Time Distribution (days, capped at 90d for clean visualization)
    lead_days = [min(h / 24.0, 90.0) for h in lead_hours]
    med_d = e1["lead_time_analysis_vn_phishing_certs"]["median_lead_time_days"]
    axes[0].hist(lead_days, bins=30, color="#337ab7", edgecolor="#1c3f5e", alpha=0.85)
    axes[0].axvline(med_d, color="#d9534f", linestyle="--", linewidth=2, label=f"Median = {med_d:.1f} days ({e1['lead_time_analysis_vn_phishing_certs']['median_lead_time_hours']:.0f}h)")
    axes[0].set_title(f"E1 (RQ1): CT Certificate Issuance Lead Time (n={len(lead_hours)} VN Phishing Certs)", fontsize=10, fontweight="bold")
    axes[0].set_xlabel("Days Between Cert Issuance (CT Log) & Blacklist Verification (capped at 90d)")
    axes[0].set_ylabel("Phishing Domain Count")
    axes[0].grid(axis="y", linestyle="--", alpha=0.4)
    axes[0].legend(frameon=True)

    # Panel 2: E2 Blind-Spot Breakdown (ViPhish-MM 1,001 Live Phishing vs VN-Context Slice)
    g_all = e2["viphish_mm_1001_live_phishing"]
    g_vn = e2["viphish_mm_vn_context_phishing"]
    cats = ["Dedicated HTTPS\n(CT Observable)", "Shared/Wildcard\nHosting (Blind Spot)", "HTTP-Only\n(Blind Spot)"]
    vals_all = [g_all["dedicated_https_observable_pct"], g_all["shared_wildcard_hosting_pct"], g_all["http_only_pct"]]
    vals_vn = [g_vn["dedicated_https_observable_pct"], g_vn["shared_wildcard_hosting_pct"], g_vn["http_only_pct"]]
    x = np.arange(len(cats))
    w = 0.36
    b1 = axes[1].bar(x - w / 2, vals_all, width=w, label=f"All Live Phishing (n={g_all['total_phishing']})", color="#5cb85c", edgecolor="#222")
    b2 = axes[1].bar(x + w / 2, vals_vn, width=w, label=f"VN-Context Phishing (n={g_vn['total_phishing']})", color="#f0ad4e", edgecolor="#222")
    axes[1].set_xticks(x)
    axes[1].set_xticklabels(cats, fontsize=8.8)
    axes[1].set_ylabel("Percentage (%)")
    axes[1].set_ylim(0, max(vals_all + vals_vn) * 1.25)
    axes[1].set_title("E2 (RQ1): CT Monitor Visibility vs. Blind Spots", fontsize=10, fontweight="bold")
    axes[1].grid(axis="y", linestyle="--", alpha=0.4)
    axes[1].legend(frameon=True, fontsize=8.5)
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            axes[1].text(bar.get_x() + bar.get_width() / 2, h + 1.0, f"{h:.1f}%", ha="center", va="bottom", fontsize=8.5, fontweight="bold")

    plt.tight_layout()
    plt.savefig(M1_DIR / "e1_e2_ct_monitor_analysis.png")
    plt.close(fig)


def write_markdown_report(e1: dict, e2: dict) -> None:
    lt = e1["lead_time_analysis_vn_phishing_certs"]
    al = e1["ct_brand_alert_precision_evaluation"]
    g_all = e2["viphish_mm_1001_live_phishing"]
    g_vn = e2["viphish_mm_vn_context_phishing"]
    m3_p = e2["m3_913_active_vn_phishing_tls_probe"]

    md = [
        "# Module M1 — Certificate Transparency (CT) Monitor Report (E1 & E2 / RQ1)",
        "",
        f"- **Generated (UTC)**: `{e1['generated_at_utc']}`",
        f"- **Monitored Vietnamese Brands**: **{e1['monitored_vn_brands_count']}** (`{e1['official_domains_allowlisted']}` official domains allowlisted)",
        "",
        "## 1. Experiment E1 (RQ1) — Early-Warning Lead Time & Alert Precision",
        "",
        "### 1.1 Certificate Issuance Lead Time (`n = " + str(lt["evaluated_phishing_certs_with_timestamps"]) + "` VN Phishing Certificates)",
        f"- **Median Lead Time**: **{lt['median_lead_time_hours']:.2f} hours** (**{lt['median_lead_time_days']:.2f} days**), 95% Bootstrap CI: `[{lt['median_lead_time_95ci_hours'][0]:.2f}h, {lt['median_lead_time_95ci_hours'][1]:.2f}h]`",
        f"- **IQR (Q25 – Q75)**: **{lt['iqr_hours']:.2f} hours** (`{lt['q25_hours']:.2f}h` – `{lt['q75_hours']:.2f}h`)",
        f"- **Hypothesis (`Median > 0h`, 95% CI excludes 0)**: **`{lt['hypothesis_median_gt_0_supported']}`**",
        f"- **Newly Issued Certs ($\le 30$ days)**: **{lt['certs_issued_within_30d_count']}** (`{lt['certs_issued_within_30d_pct']:.1f}%`)",
        "",
        "### 1.2 M1 Brand-Keyword CT Alert Precision (`n = " + f"{al['total_unique_domains_evaluated']:,}" + "` Unique Domains)",
        f"- **Alerts Triggered**: **{al['alerts_triggered']}** (`TP = {al['true_positives_phishing']}`, `FP = {al['false_positives_benign']}`)",
        f"- **Alert Precision**: **{al['precision']*100:.2f}%** (95% Wilson CI: `[{al['precision_wilson_95ci_pct'][0]:.2f}%, {al['precision_wilson_95ci_pct'][1]:.2f}%]`)",
        f"- **Benign False Positive Rate**: **{al['false_positive_rate_on_benign']*100:.2f}%**",
        "",
        "## 2. Experiment E2 (RQ1) — CT Monitor Blind-Spot Analysis",
        "",
        "| Dataset Slice | Total Phishing | Dedicated HTTPS (Observable) | Shared/Wildcard Hosting (Blind) | HTTP-Only (Blind) | Total Blind-Spot Rate (95% Wilson CI) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
        f"| **ViPhish-MM All Live Phishing** | {g_all['total_phishing']} | {g_all['dedicated_https_observable_count']} ({g_all['dedicated_https_observable_pct']:.1f}%) | {g_all['shared_wildcard_hosting_count']} ({g_all['shared_wildcard_hosting_pct']:.1f}%) | {g_all['http_only_count']} ({g_all['http_only_pct']:.1f}%) | **{g_all['total_ct_blindspot_pct']:.1f}%** `[{g_all['total_ct_blindspot_wilson_95ci'][0]}%, {g_all['total_ct_blindspot_wilson_95ci'][1]}%]` |",
        f"| **ViPhish-MM VN-Context Phishing** | {g_vn['total_phishing']} | {g_vn['dedicated_https_observable_count']} ({g_vn['dedicated_https_observable_pct']:.1f}%) | {g_vn['shared_wildcard_hosting_count']} ({g_vn['shared_wildcard_hosting_pct']:.1f}%) | {g_vn['http_only_count']} ({g_vn['http_only_pct']:.1f}%) | **{g_vn['total_ct_blindspot_pct']:.1f}%** `[{g_vn['total_ct_blindspot_wilson_95ci'][0]}%, {g_vn['total_ct_blindspot_wilson_95ci'][1]}%]` |",
        "",
        f"- **M3 Live TLS Probe (`n={m3_p['total_domains']}` VN Phishing)**: `{m3_p['tls_certificate_present_count']}` (`{m3_p['tls_certificate_present_pct']:.1f}%`) presented a live TLS certificate; `{m3_p['no_tls_or_failed_handshake_count']}` (`{m3_p['no_tls_or_failed_handshake_pct']:.1f}%`, 95% Wilson CI `[{m3_p['no_tls_wilson_95ci'][0]}%, {m3_p['no_tls_wilson_95ci'][1]}%]`) had no valid TLS handshake.",
        "",
        "Chart saved at `e1_e2_ct_monitor_analysis.png`.",
    ]
    (M1_DIR / "M1_CT_REPORT.md").write_text("\n".join(md) + "\n", encoding="utf-8")


def main() -> None:
    matcher = CTBrandMatcher()
    e2 = run_e2_blindspot(matcher)
    e1, lead_hours = run_e1_early_warning(matcher)
    plot_e1_e2(e1, e2, lead_hours)
    write_markdown_report(e1, e2)
    print("=== E1 SUMMARY ===")
    print(json.dumps(e1, indent=2, ensure_ascii=False))
    print("\n=== E2 SUMMARY ===")
    print(json.dumps(e2, indent=2, ensure_ascii=False))
    print("\n[OK] E1 & E2 completed successfully (100% offline & safe)!")


if __name__ == "__main__":
    main()
