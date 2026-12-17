# ViPhish-MM 3000 — M2 Multimodal Dataset Handover Report

- **Generated (UTC)**: `2026-12-04T18:13:10.300059+00:00`
- **Collection Window (UTC)**: `2026-12-04T13:38:10.532908+00:00` → `2026-12-04T17:10:37.832240+00:00` (**100% Post-Feb 18, 2025 Temporal Holdout**)
- **Total Unique Live URLs**: **3,001** (**1,001** Phishing + **2,000** Benign)
- **Total Multimodal Captures (DOM + Screenshot + Metadata)**: **3,562** (`P2`: 3,001, `P1`: 273, `P3`: 288)

## 1. Two-Tier Classification & Vietnamese Context Breakdown

| Metric | Phishing (n=1,001) | Benign (n=2,000) |
| :--- | :---: | :---: |
| **VN-Context Slice** (`.vn` / VN DOM / VN brand / VN source) | **465** (46.5%) | **2000** (100.0%) |
| **Vietnamese DOM Text** ($\ge 5$ diacritics) | **277** (27.7%) | **1623** (81.2%) |
| **Novel vs M4 Train Domains** (0% domain leakage) | **721** (72.0%) | **1943** (97.2%) |
| **Tier 1 (Explicit Login/OTP/Brand Impersonation)** | **497** (49.7%) | N/A |
| **Tier 2 (Suspicious / Indirect / Other)** | **504** (50.3%) | N/A |
| **Target Brand Identified** | **266** (26.6%) | N/A |

## 2. Top Impersonated Brands Detected (URL + DOM)

| Brand | Phishing Samples |
| :--- | :---: |
| `google` | 117 |
| `facebook` | 25 |
| `garena` | 18 |
| `apple` | 13 |
| `shopee` | 13 |
| `microsoft` | 11 |
| `roblox` | 10 |
| `amazon` | 7 |
| `telegram` | 6 |
| `viettel` | 6 |
| `agribank` | 6 |
| `dienmayxanh` | 5 |
| `binance` | 3 |
| `netflix` | 3 |
| `docusign` | 3 |
| `dhl` | 2 |
| `vnpay` | 2 |
| `techcombank` | 2 |
| `instagram` | 2 |
| `bidv` | 1 |

## 3. Experiment E4 (RQ3) — Cloaking & Evasion Measurement (P1 Bot vs P2 VN Desktop)

| Class | Evaluated Pairs | Cloaked URLs | Cloaking Rate | P1 Blocked/Failed | Low DOM Sim | Low Visual Sim | Login Form Only in P2 | Mean DOM Sim | Mean Visual Sim |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Phishing** | 201 | **44** | **21.89%** | 18 | 25 | 3 | 3 | 0.7924 | 0.8901 |
| **Benign** | 100 | **15** | **15.00%** | 11 | 1 | 2 | 9 | 0.8736 | 0.8775 |

Chart saved at `e4_cloaking_breakdown.png`.

## 4. Full-Dataset Dual-Channel Verification & Inter-Rater Agreement (Cohen's Kappa)

- **Protocol**: `dual_channel_5fold_oof_multimodal_verification_full_3001` across all **3,001** live URLs (**0.0% domain leakage**)
- **Raw Agreement**: **2,917 / 3,001** (**97.20%**)
- **Disagreements Flagged & Adjudicated**: **84**
- **Cohen's Kappa ($\kappa$)**: **0.9371** (`meets_proposal_threshold_0_80`: `True`)

| Verifier 1 \ Verifier 2 | Benign (0) | Phishing (1) |
| :--- | :---: | :---: |
| **Benign (0)** | 1957 | 43 |
| **Phishing (1)** | 41 | 960 |
