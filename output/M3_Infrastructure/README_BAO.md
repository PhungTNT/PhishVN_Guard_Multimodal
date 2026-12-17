# Linh M3 -> Bao M4 | Rebuilt data

Generated from **5174 reference rows** and immutable live snapshot history.

## Which file should Bao use?

- **`infrastructure_features.csv` + `enrichment_metadata.csv`**: original M3 handover filenames; each row now includes all the selected snapshot evidence from JSONL in individually named `snapshot_*` columns, plus `snapshot_raw_json` (full original selected JSON object). This retains failures like NXDOMAIN and invalid TLS even when `has_infra=0`. **Use for current-time integration/technical testing ONLY**; not for historical E3 training/evaluation. Also included under `_5174.csv` filenames.
- `live_current_features.csv` + `live_current_metadata.csv`: current infrastructure signals; **for integration and current-time inference tests ONLY**, not historical E3 training/evaluation.
- `historical_safe_features.csv` + `historical_safe_metadata.csv`: filters out post-observation snapshots; can serve as *as-of controlled* baseline input, not evidence of an official historical LightGBM experiment.
- `*_model_matrix_30.csv`: exactly 30 numeric columns + sample_id mapping; use `feature_schema.json` to select predictor columns and join by `sample_id`. NEVER use `snapshot_*` (including `snapshot_raw_json`), `sample_id`, `label`, `split`, source/status/timestamps as model predictors.
- `missingness_by_label.csv`: compare missing infrastructure by label and detect missingness bias.
- `active_domains_model_matrix_30.csv` + `active_domains_index.csv`: 2935 has_infra=1 rows; DIAGNOSTIC ACTIVE-ONLY subset. *Not* an unbiased or historical E3 score.
- Brand keywords loaded: 196 from E:\đồ án\PhishVN_Guard_Multimodal_BanGiao_215Tests\PhishVN_Guard_Multimodal_Handover\LINH_TO_BAO_M3_REBUILT_NEW\data\raw\kb_targets.json; the preview brand logic is not equivalent to M4.
- Thinh M2 manifest: supplied, see thinh_m2_join_report.json.
- `validation_report.json`: row match, counts, accepted snapshots, temporal leakage audit.
- `input/reference.csv` and `data/processed/m3_live_snapshots.jsonl`: retained source and independent evidence.

## Interpretation

- Current snapshot evidence recorded in the same CSV: **5172 / 5174** rows (including failure records). Actual available infrastructure: **2935 / 5174** rows. **2239** rows have no usable fields at current query; do not set fake values.
- Historical as-of available infrastructure: **0 / 5174** rows. Current snapshots cannot be backdated.
- Lexical extractor: **bao**. Uses Bao real extractor (must confirm Bao environment/version).
- Invalid/review-required URLs: **2**.
- Do NOT force `has_infra=1` or manufacture RDAP/TLS for inactive domains. Missingness may correlate with labels.

## Rerun

In M3 project root (Python 3.11 or 3.12):

```powershell
python .\run_m3_for_bao.py
```

For exact Bao M4 feature extractor after receiving complete Bao source: 

```powershell
python .\run_m3_for_bao.py --bao-project "F:\DO AN\Bao_M4"
```

`models/feature_extractor.py` AND `models/detector.py` must exist in Bao project.
For full authorized live refresh, run from the source M3 ZIP: 

```powershell
.\CHAY_M3_MOT_LENH.bat
```

The batch file installs dependencies, refreshes DNS/RDAP/ASN/TLS for valid unique hosts, and exports this ZIP. The CSV called infrastructure_features.csv still has CURRENT-TIME scope only.

Do not retrain on current snapshots using July historical labels/splits; collect as-of evidence or define a genuinely prospective evaluation.
