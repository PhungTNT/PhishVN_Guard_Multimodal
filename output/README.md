# PhishVN Guard — Consolidated Achieved Results (`output/`)

This directory consolidates all verified reports, metrics, predictions, charts, and SHA-256 manifests achieved across **M1, M2, M3, M4, and M5**:

## 0. `M1_CT_Monitor_E1_E2/` (Certificate Transparency Monitor — C1, RQ1, E1 & E2)
- **Monitored Vietnamese Brands**: `100` VN brands (`143` official domains allowlisted).
- **E1 (Early-Warning Lead Time & Precision)**: Median CT lead time = **`905.50 hours` (`37.73 days`)**, 95% Bootstrap CI `[823.11h, 975.45h]` (`Median > 0h` supported); Alert Precision = **`80.89%`** (95% Wilson CI `[75.25%, 85.49%]`, Benign FPR = `1.37%`) across `4,866` unique domains (`e1_ct_early_warning_report.json`).
- **E2 (CT Blind-Spot Analysis)**: On `1,001` live Phishing URLs (`ViPhish-MM`), `48.95%` are Dedicated HTTPS (CT-observable) while **`51.05%`** fall into CT blind spots (`27.77%` Shared/Wildcard Hosting + `23.28%` HTTP-only, 95% Wilson CI `[47.95%, 54.14%]`) — motivating M2–M4 multimodal detection (`e2_ct_blindspot_report.json`, `e1_e2_ct_monitor_analysis.png`, `M1_CT_REPORT.md`).

## 1. `M2_ViPhish_MM_3000/` (Dataset & Cloaking Measurement — C2, C3, E4)
- **3,001 unique live URLs** (`1,001` Phishing + `2,000` Benign, `3,562` P1/P2/P3 captures, 100% Post-Feb 18, 2025, `0` missing-file anomalies).
- **E4 Cloaking (`301` P1–P2 pairs)**: `21.89%` cloaking rate on Phishing vs `15.0%` on Benign (`e4_cloaking_summary.json`, `e4_cloaking_breakdown.png`).
- **Full-dataset Dual-Channel Verification (`3,001` URLs, 5-Fold OOF, 0% domain leakage)**: Agreement `97.20%`, **Cohen's Kappa = `0.9371`** (`annotation_kappa_report.json`).
- *(Raw 2.2 GB screenshots & HTML DOMs remain in `../ViPhish_MM_3000_M2_Handover/` to keep `output/` compact.)*

## 2. `M3_Infrastructure/` (Network Infrastructure & Parity — C3, E3)
- **2,935 active Vietnamese domains** (`exact_bao_feature_parity: true`, `42/42` SHA-256 verified, `validation_report.json`, `feature_schema.json`).

## 3. `M4_Experiments_E3_E4_E5_E6_E7_E9/` (Multimodal AI Benchmarks & Charts — C4, E3–E7, E9, E10)
- **E3 (RQ2 — M3 Ablation)**: `F1: 0.6250 -> 0.9101 (+0.2851)`, `PR-AUC: 0.7437 -> 0.9726 (+0.2289)`, `FPR@90%Recall: 48.27% -> 3.47%` (`e3_m3_ablation_report.json`).
- **E4-Full (RQ3 — Cloaking Impact on M4)**: Recall on cloaked phishing jumps from `45.45%` (P1 bot) to `79.55%` (P2 VN desktop, `+34.09%`), and reaches `92.99%` on non-cloaked phishing (`e4_m4_cloaking_report.json`).
- **E5 / E6 / E7 / E9**: Core Multimodal Stacking `F1 = 0.9181`, `PR-AUC = 0.9747`, `ROC-AUC = 0.9717`, `FPR@90%Recall = 5.92%`, E6 PhoBERT ablation (`-21.4%` Recall drop on VN DOM), E7 Evasion (`100%` vs `37.5%`), E9 Label Poisoning (`e5_e6_e7_report.md`, `pr_curve_e5.png`, `roc_curve_e5.png`).
- **E5-Full (`ViPhish-MM 3,001` Live Holdout)**: 3-slice evaluation (`Full 3,001`, `VN-Context`, `Novel-Only 0% Train Overlap`) + `pr_roc_viphish_mm_3000.png` (`e5_viphish_mm_3000_report.json`).
- **Model Integrity**: `model_manifest.json` (`10/10` SHA-256 verified).

## 4. `M5_System_And_Security/` (System Hardening, Latency & Threat Intel — C3, C5, E8, E10)
- **E8 (RQ6 — Security & Hardening Audit)**: SSRF/Scheme blocking `9/9 (100%)`, SHA-256 Integrity (`M2: 19/19`, `M3: 42/42`, `M4: 10/10`), static security scan (`0` real high-severity findings across 20 Python files), automated contract/security tests (`e8_security_audit_report.json`).
- **STRIDE Threat Model & MITRE ATT&CK Mapping**: `STRIDE_AND_MITRE_ATTACK.md`.
- **E10 (End-to-End FastAPI CPU Latency on 500 Real Pages)**: `500/500` HTTP 200, **`p50 = 252.21 ms`**, **`p95 = 285.43 ms`** (`7.0×` faster than `< 2,000 ms` target), `p99 = 315.43 ms`, `max = 410.38 ms`, `mean = 238.42 ms` (`e10_latency_report.json`, `e10_latency_distribution.png`).
- **STIX 2.1 IOCs & DNS RPZ Blocklist (C5)**: `1,001` STIX 2.1 phishing indicators ready for MISP (`phishvn_iocs_stix21.json`) + `919` unique phishing domains in DNS RPZ format (`phishvn_dns_blocklist.rpz`).
- `api-contract.json`, `SECURITY_STATUS.md`, `PRIVACY_NOTICE_DRAFT_VI.md`.
