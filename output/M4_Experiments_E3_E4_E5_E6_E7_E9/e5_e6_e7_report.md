# PHISHVN GUARD — M4 MULTIMODAL EXPERIMENTAL BENCHMARK REPORT (E3, E4 PILOT, E5, E6, E7, E9)
> **Authors:** Gia Bao (M4 AI & Detection Lead), Thuy Linh (M3 Infrastructure), Cong Thinh (M2 Sandbox Crawler)
> **Timestamp:** 2026-12-04T18:50:09Z
> **Independent Test Set:** 970 samples (Phishing: 480, Legitimate: 490, Evasion: 8)
> **Split Protocol:** Fold 4 (StratifiedGroupKFold on eTLD+1, 0 domain leakage) + Curated Multimodal/Evasion Suite

---

## 1. EXPERIMENT E5: M4 MULTIMODAL STACKING VS. BASELINE URL/LIGHTGBM

### 1.1 Overall Performance Metrics (E5)
| Model | Accuracy | Precision | Recall | F1-Score | PR-AUC | ROC-AUC | FPR @ 90% Recall | Latency p50 | Latency p95 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline URL / LightGBM** | 0.9124 | 0.9438 | 0.8750 | 0.9081 | 0.9696 | 0.9644 | 0.0633 | 1.38 ms | 1.8 ms |
| **M4 Multimodal Stacking** | **0.9196** | **0.9258** | **0.9104** | **0.9181** | **0.9747** | **0.9717** | **0.0592** | 1.73 ms | 2.54 ms |
| *Improvement (Delta)* | *+0.0072* | *-0.0180* | *+0.0354* | *+0.0100* | *+0.0051* | *+0.0073* | *-0.0041* | - | - |

### 1.2 Confusion Matrix
- **M4 Multimodal Stacking:** TP = 437, TN = 455, FP = 35, FN = 43
- **Baseline LightGBM:** TP = 420, TN = 465, FP = 25, FN = 60

---

## 2. EXPERIMENT E6: ABLATION STUDY (REMOVING BRANCH B — PHOBERT DOM NLP)

### 2.1 Overall Independent Test Set
| Configuration | Precision | Recall | F1-Score | PR-AUC | F1 Drop | Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **M4 Full Pipeline** | 0.9258 | 0.9104 | **0.9181** | **0.9747** | - | Full Multimodal: URL/M3 + Visual Phishpedia + PhoBERT NLP |
| **M4 w/o PhoBERT (Ablation)** | 0.9254 | 0.9042 | 0.9146 | 0.9732 | **-0.0035** | Without Vietnamese semantic DOM analysis |

### 2.2 Text-Rich Vietnamese DOM Subset (APK Malware, VietQR, Social Engineering)
- **Evaluated Samples:** 18 Vietnamese DOM samples
- **M4 Full (With PhoBERT):** Recall = **92.9%**, F1 = **0.9286**
- **M4 w/o PhoBERT:** Recall = 71.4%, F1 = 0.8000
- **Degradation w/o PhoBERT:** Recall drop: **-21.4%**, F1 drop: **-0.1286**

---

## 3. EXPERIMENT E7: ADVERSARIAL EVASION ROBUSTNESS

| Model | Evasion Samples | Evasion Recall | Precision | Robustness Analysis |
| :--- | :---: | :---: | :---: | :--- |
| **Baseline URL / LightGBM** | 8 | 37.5% | 1.0000 | Vulnerable to Cyrillic Homoglyphs, Subdomain Cloaking & Unaccented Text |
| **M4 Multimodal Stacking** | 8 | **100.0%** | **1.0000** | Detects 100% via Phishpedia Visual Logo Verification & PhoBERT Semantics |
| *Recall Gain* | - | *+62.5%* | - | **Significant robustness gain** against adversarial evasion |

---

## 4. EXPERIMENT E3: NETWORK INFRASTRUCTURE ABLATION STUDY (RQ2 — THUY LINH M3)

### 4.1 Dedicated M3 Ablation on 2,935 Active Vietnamese Domains (`e3_m3_ablation_report.json`, Held-out Test = 587 Domains, 0% Domain Leakage)
| Configuration | F1-Score | PR-AUC | ROC-AUC | Precision | Recall | FPR @ 90% Recall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **URL Lexical-Only (17 features)** | 0.6142 | 0.7373 | 0.8362 | 0.5909 | 0.6393 | 0.4530 |
| **URL + M3 Infrastructure (30 features)** | **0.8532** | **0.9396** | **0.9654** | **0.8652** | **0.8415** | **0.1163** |
| *M3 Infrastructure Gain (95% Bootstrap CI)* | **+0.2390** `[+0.1737, +0.3063]` | **+0.2018** `[+0.1477, +0.2637]` | **+0.1292** | **+0.2743** | **+0.2022** | **-0.3367** |

### 4.2 Multimodal Pipeline End-to-End Evaluation with Cached M3 Metadata
| Configuration | F1-Score | PR-AUC | FPR @ 90% Recall | Latency p50 | Role of M3 Infrastructure (Thuy Linh) |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **M4 With M3 Infrastructure** | **0.9181** | **0.9747** | **0.0592** | 1.73 ms | Integrates RDAP domain age, DNS TTL, TLS issuer, and ASN features |
| **M4 Without Infrastructure** | 0.9076 | 0.9727 | 0.0714 | 1.73 ms | Graceful fallback when network metadata is offline/unavailable |
| *M3 Contribution* | *+0.0105* | - | *-0.0122* | - | Reduces false positives on established domains |

---

## 5. EXPERIMENT E9: LABEL POISONING ROBUSTNESS (RQ6)

| Poisoning Rate | Random Flip Mean F1 | Random Flip Target Brand FPR | Targeted Poisoning Mean F1 | Targeted Poisoning Target Brand FPR |
| :--- | :---: | :---: | :---: | :---: |
| **0%** | 0.9300 | 0.0000 | 0.9300 | 0.0000 |
| **5%** | 0.9301 | 0.0000 | 0.9296 | 0.0400 |
| **10%** | 0.9277 | 0.0000 | 0.9254 | 0.1200 |
| **20%** | 0.9102 | 0.0300 | 0.9049 | 1.0000 |

---

## 6. GENERATED BENCHMARK ARTIFACTS
- `e5_e6_e7_predictions.csv`: Per-sample predictions across all evaluated configurations.
- `pr_curve_e5.png`: Precision-Recall Curve comparing M4 Multimodal Stacking, Baseline LightGBM, and Ablation.
- `roc_curve_e5.png`: Receiver Operating Characteristic (ROC) Curve.
- `e5_e6_e7_benchmark.json`: Complete JSON metrics and 95% Paired Bootstrap Confidence Intervals.
- `e3_m3_ablation_report.json`: Dedicated E3 ablation study on Thuy Linh's 2,935 active M3 domains.
- `m4_thinh_pilot_40_report.json` & `m4_p1_vs_p2_cloaking_comparison.csv`: Pilot E4 multi-profile (P1-P4) evaluation on Cong Thinh's 40 captures.
- `benchmark_execution.log`: Real-time execution log.