# PhishVN Guard — STRIDE Threat Model (C5) & MITRE ATT&CK Mapping (C3)

## 1. STRIDE Threat Model (System Architecture: Chrome Extension MV3 → Local FastAPI → M4 AI → Sandbox)

| STRIDE Category | Threat Scenario | Affected Component | Implemented Mitigation in PhishVN Guard | Verification Status |
| :--- | :--- | :--- | :--- | :---: |
| **S — Spoofing** | Malicious webpage spoofs extension alert UI or calls local API pretending to be the browser extension. | Chrome Extension MV3, FastAPI (`api/main.py`) | Extension renders warnings in isolated extension popup/shadow context; local FastAPI binds to `127.0.0.1` with strict CORS & API contract (`contracts/api-contract.json`). | ✅ Verified (E8) |
| **T — Tampering** | Attacker modifies model weights (`baseline_lgbm.joblib`, PhoBERT, Phishpedia KB) or poisons training labels. | `models/weights/`, `vn_brands_kb.json`, M2/M3 datasets | Cryptographic SHA-256 manifests (`models/model_manifest.json`: 10/10, M3: 42/42, M2: 19/19); Label Poisoning quantified in **E9** (`0%–20%`). | ✅ Verified (E8, E9) |
| **R — Repudiation** | Lack of provenance trail for dataset labels, crawl egress IP, or inference verdicts. | M2 Crawler, M3 Enrichment, M4 Pipeline | Structured `provenance.json`, egress IP/country logging (`VN`), ISO-8601 `collected_at`, `crawl_state.jsonl`, and structured per-branch reason codes in M4 API response. | ✅ Verified |
| **I — Information Disclosure** | Sensitive user credentials/DOM data leaked to third-party cloud APIs; or SSRF leaks local/LAN/cloud metadata (`169.254.169.254`). | FastAPI, M2 Playwright Crawler, M3 DNS/RDAP/TLS | 100% local inference (zero third-party LLM/API transmission, `PRIVACY_NOTICE_DRAFT_VI.md`); strict SSRF/RFC1918/localhost/scheme blocker on navigation & sub-requests. | ✅ Verified (E8) |
| **D — Denial of Service** | Attacker serves oversized HTML DOM bombs (`> 5 MB`), huge images, infinite redirects, or popups to crash crawler/API. | M2 Crawler, M4 `trained_pipeline.py`, FastAPI | Hard payload caps (`MAX_HTML_BYTES = 5 MB`, image size guards), 15s navigation timeout, `accept_downloads=False`, `service_workers="block"`, popup auto-close, `p95 < 2s` latency. | ✅ Verified (E8, E10) |
| **E — Elevation of Privilege** | Malicious phishing page attempts drive-by download (`.exe`/`.apk`/`.ps1`) or browser exploit during crawling. | M2 Headless Chromium | Ephemeral incognito contexts, `accept_downloads=False`, `permissions=[]`, executable/archive/macro route blocking, passive read-only capture (`interaction=False`). | ✅ Verified (E8) |

---

## 2. MITRE ATT&CK Mapping of Observed Vietnamese Phishing Campaigns (C3)

| MITRE ATT&CK Tactic | Technique ID & Name | Empirical Evidence Observed in PhishVN Guard (`ViPhish-MM` & E1–E4) | Detection Layer |
| :--- | :--- | :--- | :---: |
| **Resource Development** | **T1583.001** — Acquire Infrastructure: Domains | Attackers register brand-impersonating domains (`techcombank`, `agribank`, `vietinbank`, `shopee`, `garena`, `dienmayxanh`) on cheap/suspicious TLDs (`.top`, `.xyz`, `.shop`, `.cfd`, `.live`). | **M1 (CT) + M3 (RDAP)** |
| **Resource Development** | **T1588.004** — Obtain Capabilities: Digital Certificates | **E1**: `218` VN phishing certs issued via free automated CAs (`Let's Encrypt`: 80, `Google Trust Services`: 60), appearing in CT logs a median of **37.73 days (`905.5h`)** before blacklist verification. | **M1 (CT Monitor)** |
| **Resource Development** | **T1583.006** — Acquire Infrastructure: Web Services | **E2**: **`27.77%`** (`278 / 1,001`) of live phishing URLs abuse free shared/wildcard hosting (`*.pages.dev`, `*.vercel.app`, `*.workers.dev`, `*.bolt.host`, `*.github.io`), creating a CT blind spot. | **M4 (Multimodal AI)** |
| **Initial Access** | **T1566.002** — Phishing: Spearphishing Link | **1,001** live post-Feb 2025 phishing URLs targeting banking, e-wallets, e-commerce, gaming, and government services (`465` VN-context). | **M4 + M5 Extension** |
| **Defense Evasion** | **T1497 / T1027** — Virtualization/Sandbox Evasion & Cloaking | **E4**: **`21.89%`** (`44 / 201`) of phishing URLs exhibit P1-bot vs P2-VN-desktop cloaking (`12.5×` higher DOM divergence than benign), slashing bot-only Recall from **`79.55%` → `45.45%`**. | **M2 (P2 VN Profile)** |
| **Defense Evasion** | **T1036.005** — Masquerading: Match Legitimate Name/Location | **E7**: Cyrillic/IDN homoglyphs, subdomain spoofing, and unaccented Vietnamese text drop URL-only Recall to `37.5%`; M4 Multimodal recovers **100.0% Recall**. | **M4 (Phishpedia + PhoBERT)** |
| **Credential Access** | **T1056.003** — Input Capture: Web Portal Capture | **497 / 1,001 (`49.7%`)** Tier-1 phishing pages host explicit credential/OTP/payment/VietQR/APK-lure forms (`E6`: PhoBERT boosts VN DOM Recall by **`+21.4%`**). | **M4 (PhoBERT DOM)** |
