# Module M1 — Certificate Transparency (CT) Monitor Report (E1 & E2 / RQ1)

- **Generated (UTC)**: `2026-12-04T19:35:35.154841+00:00`
- **Monitored Vietnamese Brands**: **100** (`143` official domains allowlisted)

## 1. Experiment E1 (RQ1) — Early-Warning Lead Time & Alert Precision

### 1.1 Certificate Issuance Lead Time (`n = 218` VN Phishing Certificates)
- **Median Lead Time**: **905.50 hours** (**37.73 days**), 95% Bootstrap CI: `[823.11h, 975.45h]`
- **IQR (Q25 – Q75)**: **1488.41 hours** (`472.06h` – `1960.47h`)
- **Hypothesis (`Median > 0h`, 95% CI excludes 0)**: **`True`**
- **Newly Issued Certs ($\le 30$ days)**: **82** (`37.6%`)

### 1.2 M1 Brand-Keyword CT Alert Precision (`n = 4,866` Unique Domains)
- **Alerts Triggered**: **225** (`TP = 182`, `FP = 43`)
- **Alert Precision**: **80.89%** (95% Wilson CI: `[75.25%, 85.49%]`)
- **Benign False Positive Rate**: **1.37%**

## 2. Experiment E2 (RQ1) — CT Monitor Blind-Spot Analysis

| Dataset Slice | Total Phishing | Dedicated HTTPS (Observable) | Shared/Wildcard Hosting (Blind) | HTTP-Only (Blind) | Total Blind-Spot Rate (95% Wilson CI) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **ViPhish-MM All Live Phishing** | 1001 | 490 (49.0%) | 278 (27.8%) | 233 (23.3%) | **51.0%** `[47.95%, 54.14%]` |
| **ViPhish-MM VN-Context Phishing** | 465 | 197 (42.4%) | 113 (24.3%) | 155 (33.3%) | **57.6%** `[53.1%, 62.05%]` |

- **M3 Live TLS Probe (`n=913` VN Phishing)**: `167` (`18.3%`) presented a live TLS certificate; `746` (`81.7%`, 95% Wilson CI `[79.07%, 84.08%]`) had no valid TLS handshake.

Chart saved at `e1_e2_ct_monitor_analysis.png`.
