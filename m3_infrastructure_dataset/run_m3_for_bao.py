#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate two separate, audited M3 outputs for Bao/M4 from stored snapshots.

1) CURRENT: real live metadata (for current-time integration/technical testing).
2) HISTORICAL: as-of-only metadata, protected from future data leakage.

Offline by default. --refresh-live --allow-network explicitly re-collects CURRENT metadata.
For exact 30 M4 features, point --bao-project at Bao's complete source.
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
import subprocess
import shutil
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
from feature_extractor import FEATURE_NAMES, SNAPSHOT_COLUMNS, EXTRACTOR_VERSION, generate, sha256, load_brand_keywords


def read_csv(path: Path) -> list[dict]:
    with path.open('r', newline='', encoding='utf-8-sig') as f:
        return list(csv.DictReader(f))


def write_csv(path: Path, rows: list[dict], fieldnames: list[str]) -> None:
    with path.open('w', newline='', encoding='utf-8-sig') as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def checked_counts(input_path: Path, features: list[dict], meta: list[dict]) -> dict:
    source = read_csv(input_path)
    source_ids = [str(r.get('id') or r.get('sample_id') or '').strip() for r in source]
    if not source or len(source_ids) != len(set(source_ids)) or '' in source_ids:
        raise ValueError('Input has no rows or has invalid/duplicate sample IDs')
    if [r['sample_id'] for r in features] != source_ids:
        raise ValueError('Feature sample IDs do not match source IDs in order')
    if [r['sample_id'] for r in meta] != source_ids:
        raise ValueError('Metadata sample IDs do not match source IDs in order')
    for row, src in zip(features, source):
        if row['label'] != src['label'] or row['split'] != src['split']:
            raise ValueError(f'Label or split changed for {row["sample_id"]}')
        for name in FEATURE_NAMES:
            val = float(row[name])
            if not -float('inf') < val < float('inf'):
                raise ValueError(f'Nonfinite feature {name} for {row["sample_id"]}')
        if row['has_infra'] == '1.0' and row['url_validation_status'] != 'valid':
            raise ValueError('Invalid URL unexpectedly has accepted infra')
    has_infra = sum(float(r['has_infra']) == 1.0 for r in features)
    snapshot_recorded = sum(r.get('snapshot_recorded') == '1' for r in features)
    if snapshot_recorded < has_infra:
        raise ValueError('Row has real infrastructure but no attached snapshot evidence')
    for r in features:
        if r.get('snapshot_recorded') == '1' and not r.get('snapshot_raw_json'):
            raise ValueError('Snapshot evidence missing from infrastructure_features.csv')
    leak = sum(float(f['has_infra']) == 1.0 and m['snapshot_time_relation'] != 'at_or_before_observation'
               for f, m in zip(features, meta))
    return {
        'rows': len(features), 'with_infrastructure': has_infra,
        'rows_with_snapshot_evidence': snapshot_recorded,
        'rows_with_failed_or_empty_infra_snapshot': snapshot_recorded - has_infra,
        'without_infrastructure': len(features) - has_infra,
        'by_label': dict(collections.Counter(r['label'] for r in features)),
        'infra_by_label': {label: sum(float(r['has_infra']) == 1.0 for r in features if r['label'] == label)
                           for label in sorted({r['label'] for r in features})},
        'invalid_url_rows': sum(r['url_validation_status'] != 'valid' for r in features),
        'temporal_violation_count': leak,
        'non_historical_snapshots': sum(m['snapshot_time_relation'] == 'after_observation' for m in meta),
        'usable_for_history': sum(m['snapshot_usable_for_history'] == 'yes' for m in meta),
    }


def make_package(input_path: Path, snapshots: Path, outdir: Path, bao_project: Path | None,
                 brand_kb: Path | None = None, thinh_manifest: Path | None = None) -> dict:
    if not input_path.is_file() or not snapshots.is_file():
        raise FileNotFoundError(f'Input/snapshot missing: {input_path} | {snapshots}')
    if brand_kb is None and (ROOT / 'data/raw/kb_targets.json').is_file():
        brand_kb = ROOT / 'data/raw/kb_targets.json'
    brands = load_brand_keywords(brand_kb)
    mode = 'preview'
    if bao_project is not None:
        bao_project = bao_project.resolve()
        for rel in ('models/feature_extractor.py', 'models/detector.py'):
            if not (bao_project / rel).is_file():
                raise FileNotFoundError(f'Bao mode needs {bao_project / rel}')
        sys.path.insert(0, str(bao_project))
        mode = 'bao'
    if mode == 'bao' and not brands:
        raise ValueError('M4 mode requires --brand-kb real KB; no silent zero-brand parity')
    outdir.mkdir(parents=True, exist_ok=True)
    target = outdir / 'LINH_TO_BAO_M3_REBUILT'
    target_zip = outdir / 'LINH_TO_BAO_M3_REBUILT.zip'
    with tempfile.TemporaryDirectory(prefix='m3_bao_') as folder:
        tmp = Path(folder)
        # Two separate exports. DO NOT silently put future DNS into historical train/test.
        historical_info = generate(input_path, tmp / 'historical_safe_features.csv',
                                   tmp / 'historical_safe_metadata.csv', snapshots, mode, False, brands)
        current_info = generate(input_path, tmp / 'live_current_features.csv',
                                tmp / 'live_current_metadata.csv', snapshots, mode, True, brands)
        historical_rows = read_csv(tmp / 'historical_safe_features.csv')
        historical_meta = read_csv(tmp / 'historical_safe_metadata.csv')
        current_rows = read_csv(tmp / 'live_current_features.csv')
        current_meta = read_csv(tmp / 'live_current_metadata.csv')
        # Compatibility names expected by Bao M4 / original M3 handover.
        # These are byte-identical aliases of the CURRENT-TIME snapshot output.
        # Do not interpret them as valid historical E3 training inputs.
        for alias, source in (
            ('infrastructure_features.csv', 'live_current_features.csv'),
            ('infrastructure_features_5174.csv', 'live_current_features.csv'),
            ('enrichment_metadata.csv', 'live_current_metadata.csv'),
            ('enrichment_metadata_5174.csv', 'live_current_metadata.csv'),
        ):
            shutil.copy2(tmp / source, tmp / alias)
        h = checked_counts(input_path, historical_rows, historical_meta)
        c = checked_counts(input_path, current_rows, current_meta)
        if h['temporal_violation_count']:
            raise ValueError('HISTORICAL LEAKAGE DETECTED: as-of filtering failed!')
        if len(current_rows) != len(historical_rows):
            raise ValueError('Historical/current row count mismatch')
        # Ready-to-join feature-only matrices, 30 known columns, NO target or metadata in X.
        fields = ['sample_id'] + FEATURE_NAMES
        write_csv(tmp / 'live_model_matrix_30.csv',
                  [{key: r[key] for key in fields} for r in current_rows], fields)
        write_csv(tmp / 'historical_safe_model_matrix_30.csv',
                  [{key: r[key] for key in fields} for r in historical_rows], fields)
        # Bảo's requested active-only diagnostic subset; not an unbiased E3 test set.
        active_rows = [r for r in current_rows if float(r['has_infra']) == 1.0]
        write_csv(tmp / 'active_domains_model_matrix_30.csv',
                  [{key: r[key] for key in fields} for r in active_rows], fields)
        write_csv(tmp / 'active_domains_full_features.csv', active_rows, list(current_rows[0]))
        write_csv(tmp / 'active_domains_index.csv',
                  [{k: r[k] for k in ('sample_id', 'label', 'split', 'observed_at')} for r in active_rows],
                  ['sample_id', 'label', 'split', 'observed_at'])
        active_counts = {label: {'all': sum(r['label'] == label for r in current_rows),
                                 'active': sum(r['label'] == label for r in active_rows)}
                         for label in sorted({r['label'] for r in current_rows})}
        (tmp / 'active_selection_report.json').write_text(json.dumps({
            'active_count': len(active_rows), 'total': len(current_rows),
            'by_label': active_counts,
            'warning': 'Active-only subset is selection-biased and post-observation; NOT valid historical E3 evaluation.'
        }, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        # Thinh M2 manifest is optional, must be supplied by Thinh: never forge IDs/labels.
        m2_result = None
        if thinh_manifest is not None:
            if not thinh_manifest.is_file():
                raise FileNotFoundError(f'M2 Thinh manifest not found: {thinh_manifest}')
            m2_hist = generate(thinh_manifest, tmp / 'thinh_m2_historical_safe_features.csv',
                               tmp / 'thinh_m2_historical_safe_metadata.csv', snapshots, mode, False, brands)
            m2_live = generate(thinh_manifest, tmp / 'thinh_m2_live_features.csv',
                               tmp / 'thinh_m2_live_metadata.csv', snapshots, mode, True, brands)
            m2_rows = read_csv(tmp / 'thinh_m2_live_features.csv')
            m2_metas = read_csv(tmp / 'thinh_m2_live_metadata.csv')
            m2_result = {'input': str(thinh_manifest),
                         'current': checked_counts(thinh_manifest, m2_rows, m2_metas),
                         'historical_snapshot_accepted': m2_hist['accepted_snapshot_rows']}
            (tmp / 'input').mkdir(parents=True, exist_ok=True)
            shutil.copy2(thinh_manifest, tmp / 'input/thinh_m2_manifest.csv')
            (tmp / 'thinh_m2_join_report.json').write_text(
                json.dumps(m2_result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        audit_rows = []
        for view, rows in [('current', current_rows), ('historical', historical_rows)]:
            for label in sorted({r['label'] for r in rows}):
                group = [r for r in rows if r['label'] == label]
                audit_rows.append({
                    'view': view, 'label': label, 'total': len(group),
                    'infra_present': sum(float(r['has_infra']) == 1.0 for r in group),
                    'infra_missing': sum(float(r['has_infra']) == 0.0 for r in group),
                })
        write_csv(tmp / 'missingness_by_label.csv', audit_rows,
                  ['view', 'label', 'total', 'infra_present', 'infra_missing'])
        # Exact metadata and explicit approval semantics; no false "official ready" claim.
        schema = {
            'schema_version': 'linh-m3-rebuilt-1.1',
            'feature_names': FEATURE_NAMES,
            'feature_count': len(FEATURE_NAMES),
            'snapshot_evidence_columns': SNAPSHOT_COLUMNS,
            'snapshot_evidence_column_count': len(SNAPSHOT_COLUMNS),
            'snapshot_evidence_rule': 'Only in current-time compatibility CSV; exclude ALL snapshot_* columns from model input',
            'snapshot_raw_json_column': 'snapshot_raw_json',
            'join_key': 'sample_id', 'target': 'label', 'split': 'split',
            'extractor_mode': mode,
            'compatibility_feature_file': 'infrastructure_features.csv',
            'compatibility_metadata_file': 'enrichment_metadata.csv',
            'compatibility_scope': 'CURRENT-TIME INTEGRATION ONLY; NOT HISTORICAL E3',
            'brand_kb_path': str(brand_kb) if brand_kb else None,
            'brand_keyword_count': len(brands),
            'preview_brand_flags_are_heuristic': mode == 'preview',
            'active_selection_file': 'active_domains_model_matrix_30.csv',
            'thinh_m2_join': m2_result,
            'exact_bao_feature_parity': mode == 'bao',
            'model_input_rule': 'ONLY feature_names, in this exact order; sample_id is join key and NOT predictor',
            'source_sha256': sha256(input_path), 'snapshots_sha256': sha256(snapshots),
            'current': {'file':'live_current_features.csv', 'metadata':'live_current_metadata.csv',
                        'use':'CURRENT-TIME INTEGRATION/INFERENCE TESTING ONLY',
                        'historical_e3_eligible':False, **c},
            'historical': {'file':'historical_safe_features.csv', 'metadata':'historical_safe_metadata.csv',
                           'use':'HISTORICAL AS-OF FEATURES, NOT PROOF OF E3 PERFORMANCE', **h},
            'country_semantics':'ISO 3166-1 alpha-2 estimate of selected public IP GeoIP location; may be CDN/Anycast and not registrant country',
            'country_model_use':'Informational, NOT in 30 numeric model feature list; requires separate approved feature engineering',
            'warning':'A current DNS/RDAP/ASN/TLS query cannot recover historical July 2026 infrastructure. Do NOT use current features with old labels/splits for official E3 evaluation.',
        }
        (tmp / 'feature_schema.json').write_text(json.dumps(schema, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
        report = {
            'version': '1.1', 'generated_at_utc': datetime.now(timezone.utc).isoformat(),
            'input': str(input_path), 'snapshots': str(snapshots),
            'source_sha256': sha256(input_path), 'snapshots_sha256': sha256(snapshots),
            'extractor_mode': mode, 'current': c, 'historical': h,
            'producer': 'run_m3_for_bao.py', 'brand_keyword_count': len(brands),
            'active_domains': len(active_rows), 'thinh_m2_joined': m2_result is not None,
            'exact_bao_feature_parity': mode == 'bao',
            'official_historical_e3_ready': False,
            'current_output_scope': 'technical integration / current inference, not historical model evaluation',
        }
        (tmp / 'validation_report.json').write_text(json.dumps(report, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')
        readme = f'''# Linh M3 -> Bao M4 | Rebuilt data\n\nGenerated from **{len(current_rows)} reference rows** and immutable live snapshot history.\n\n## Which file should Bao use?\n\n- **`infrastructure_features.csv` + `enrichment_metadata.csv`**: original M3 handover filenames; each row now includes all the selected snapshot evidence from JSONL in individually named `snapshot_*` columns, plus `snapshot_raw_json` (full original selected JSON object). This retains failures like NXDOMAIN and invalid TLS even when `has_infra=0`. **Use for current-time integration/technical testing ONLY**; not for historical E3 training/evaluation. Also included under `_5174.csv` filenames.\n- `live_current_features.csv` + `live_current_metadata.csv`: current infrastructure signals; **for integration and current-time inference tests ONLY**, not historical E3 training/evaluation.\n- `historical_safe_features.csv` + `historical_safe_metadata.csv`: filters out post-observation snapshots; can serve as *as-of controlled* baseline input, not evidence of an official historical LightGBM experiment.\n- `*_model_matrix_30.csv`: exactly 30 numeric columns + sample_id mapping; use `feature_schema.json` to select predictor columns and join by `sample_id`. NEVER use `snapshot_*` (including `snapshot_raw_json`), `sample_id`, `label`, `split`, source/status/timestamps as model predictors.\n- `missingness_by_label.csv`: compare missing infrastructure by label and detect missingness bias.\n- `active_domains_model_matrix_30.csv` + `active_domains_index.csv`: {len(active_rows)} has_infra=1 rows; DIAGNOSTIC ACTIVE-ONLY subset. *Not* an unbiased or historical E3 score.\n- Brand keywords loaded: {len(brands)} from {brand_kb}; the preview brand logic is not equivalent to M4.\n- Thinh M2 manifest: {'supplied, see thinh_m2_join_report.json' if m2_result else 'not supplied; ask Thinh for the actual manifest.csv'}.\n- `validation_report.json`: row match, counts, accepted snapshots, temporal leakage audit.\n- `input/reference.csv` and `data/processed/m3_live_snapshots.jsonl`: retained source and independent evidence.\n\n## Interpretation\n\n- Current snapshot evidence recorded in the same CSV: **{c['rows_with_snapshot_evidence']} / {c['rows']}** rows (including failure records). Actual available infrastructure: **{c['with_infrastructure']} / {c['rows']}** rows. **{c['without_infrastructure']}** rows have no usable fields at current query; do not set fake values.\n- Historical as-of available infrastructure: **{h['with_infrastructure']} / {h['rows']}** rows. Current snapshots cannot be backdated.\n- Lexical extractor: **{mode}**. {'Uses Bao real extractor (must confirm Bao environment/version).' if mode == 'bao' else 'PREVIEW ONLY: numerical schema compatible, lexical values NOT verified against Bao M4 code. No official model training or inference until Bao reruns with --bao-project.'}\n- Invalid/review-required URLs: **{c['invalid_url_rows']}**.\n- Do NOT force `has_infra=1` or manufacture RDAP/TLS for inactive domains. Missingness may correlate with labels.\n\n## Rerun\n\nIn M3 project root (Python 3.11 or 3.12):\n\n```powershell\npython .\\run_m3_for_bao.py\n```\n\nFor exact Bao M4 feature extractor after receiving complete Bao source: \n\n```powershell\npython .\\run_m3_for_bao.py --bao-project "F:\\DO AN\\Bao_M4"\n```\n\n`models/feature_extractor.py` AND `models/detector.py` must exist in Bao project.\nFor full authorized live refresh, run from the source M3 ZIP: \n\n```powershell\n.\\CHAY_M3_MOT_LENH.bat\n```\n\nThe batch file installs dependencies, refreshes DNS/RDAP/ASN/TLS for valid unique hosts, and exports this ZIP. The CSV called infrastructure_features.csv still has CURRENT-TIME scope only.\n\nDo not retrain on current snapshots using July historical labels/splits; collect as-of evidence or define a genuinely prospective evaluation.\n'''
        (tmp / 'README_BAO.md').write_text(readme, encoding='utf-8')
        # Retain code and evidence in export (no need for Linh to send two ZIPs).
        shutil.copy2(ROOT / 'feature_extractor.py', tmp / 'feature_extractor.py')
        shutil.copy2(ROOT / 'run_m3_for_bao.py', tmp / 'run_m3_for_bao.py')
        if (ROOT / 'whois_fallback_m3.py').is_file():
            shutil.copy2(ROOT / 'whois_fallback_m3.py', tmp / 'whois_fallback_m3.py')
        shutil.copy2(ROOT / 'collect_live_snapshots.py', tmp / 'collect_live_snapshots.py')
        if (ROOT / 'backfill_geo_country.py').is_file():
            shutil.copy2(ROOT / 'backfill_geo_country.py', tmp / 'backfill_geo_country.py')
        if (ROOT / 'repair_missing_m3.py').is_file():
            shutil.copy2(ROOT / 'repair_missing_m3.py', tmp / 'repair_missing_m3.py')
        if (ROOT / 'CHAY_BO_SUNG_COUNTRY.bat').is_file():
            shutil.copy2(ROOT / 'CHAY_BO_SUNG_COUNTRY.bat', tmp / 'CHAY_BO_SUNG_COUNTRY.bat')
        shutil.copy2(ROOT / 'requirements.txt', tmp / 'requirements.txt')
        (tmp / 'input').mkdir(exist_ok=True)
        if brand_kb is not None:
            (tmp / 'data/raw').mkdir(parents=True, exist_ok=True)
            shutil.copy2(brand_kb, tmp / 'data/raw/kb_targets.json')
        shutil.copy2(input_path, tmp / 'input/reference.csv')
        (tmp / 'data/processed').mkdir(parents=True)
        shutil.copy2(snapshots, tmp / 'data/processed/m3_live_snapshots.jsonl')
        if (ROOT / 'dist/country_geoip_report.json').is_file():
            shutil.copy2(ROOT / 'dist/country_geoip_report.json', tmp / 'country_geoip_report.json')
        if (ROOT / 'dist/m3_missing_report.json').is_file():
            shutil.copy2(ROOT / 'dist/m3_missing_report.json', tmp / 'm3_missing_report.json')
        shutil.copytree(ROOT / 'security', tmp / 'security', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        # Consistent checksums make handover verifiable.
        from feature_extractor import sha256 as file_hash
        checksums = []
        for f in sorted(p for p in tmp.rglob('*') if p.is_file()):
            checksums.append(f'{file_hash(f)}  {f.relative_to(tmp).as_posix()}')
        (tmp / 'CHECKSUMS.sha256').write_text('\n'.join(checksums) + '\n', encoding='utf-8')
        # Stage atomically: only publish if both outputs were generated and audited.
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(tmp, target)
        if target_zip.exists():
            target_zip.unlink()
        with zipfile.ZipFile(target_zip, 'w', zipfile.ZIP_DEFLATED, compresslevel=8) as archive:
            for f in sorted(p for p in target.rglob('*') if p.is_file()):
                archive.write(f, f.relative_to(outdir))
    # Convenient direct files for Bao and for Linh's local inspection.
    # They are copies of audited current-time output, NEVER historical E3 features.
    shutil.copy2(target / 'infrastructure_features.csv', outdir / 'infrastructure_features.csv')
    shutil.copy2(target / 'enrichment_metadata.csv', outdir / 'enrichment_metadata.csv')
    # Compatibility with Linh's old path. The old project has a 7-row DOM demo
    # called data/processed/infrastructure_features.csv; preserve it once before
    # replacing that path with the audited 5174-row output.
    compatibility_csv = ROOT / 'data/processed/infrastructure_features.csv'
    compatibility_csv.parent.mkdir(parents=True, exist_ok=True)
    legacy_backup = compatibility_csv.with_name('infrastructure_features_LEGACY_BACKUP.csv')
    if compatibility_csv.is_file() and not legacy_backup.exists():
        shutil.copy2(compatibility_csv, legacy_backup)
    temporary_csv = compatibility_csv.with_name('infrastructure_features.NEW.csv')
    shutil.copy2(target / 'infrastructure_features.csv', temporary_csv)
    temporary_csv.replace(compatibility_csv)
    report['compatibility_csv'] = str(compatibility_csv.resolve())
    report['zip_path'] = str(target_zip.resolve())
    report['folder_path'] = str(target.resolve())
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, default=ROOT / 'input/phishvn_balanced_reference.csv')
    parser.add_argument('--snapshots', type=Path, default=ROOT / 'data/processed/m3_live_snapshots.jsonl')
    parser.add_argument('--out-dir', type=Path, default=ROOT / 'dist')
    parser.add_argument('--brand-kb', type=Path, default=None, help='Actual kb_targets.json (100 VN brands)')
    parser.add_argument('--thinh-manifest', type=Path, default=None, help='Real Thinh M2 manifest with id, url, label, split')
    parser.add_argument('--bao-project', type=Path, default=None,
                        help='Path to Bao complete M4 source with models/feature_extractor.py and models/detector.py')
    parser.add_argument('--refresh-live', action='store_true',
                        help='Requery ALL valid unique domains, CURRENT-ONLY metadata; requires --allow-network')
    parser.add_argument('--collect-new', action='store_true',
                        help='Collect only missing unique domains; requires --allow-network')
    parser.add_argument('--retry-failed', action='store_true',
                        help='Requery only transient failures and absent domains; requires --allow-network')
    parser.add_argument('--allow-network', action='store_true',
                        help='Acknowledge that DNS/RDAP/ASN/TLS queries are allowed in your lab')
    parser.add_argument('--timeout', type=float, default=3.0)
    parser.add_argument('--delay', type=float, default=2.0)
    args = parser.parse_args()
    network_modes = sum(bool(v) for v in (args.refresh_live, args.collect_new, args.retry_failed))
    if network_modes > 1:
        parser.error('Choose only one of --refresh-live, --collect-new or --retry-failed')
    if network_modes and not args.allow_network:
        parser.error('Network collection requires --allow-network on an authorized lab network')
    if args.allow_network and not network_modes:
        parser.error('--allow-network needs --refresh-live, --collect-new or --retry-failed')
    if args.timeout <= 0 or args.delay < 1:
        parser.error('--timeout > 0 and --delay >= 1 required')
    if network_modes:
        command = [sys.executable, str(ROOT / 'collect_live_snapshots.py'),
                   '--input', str(args.input.resolve()), '--out', str(args.snapshots.resolve()),
                   '--limit', '0', '--timeout', str(args.timeout), '--delay', str(args.delay),
                   '--allow-network', '--all']
        if args.refresh_live:
            command.append('--refresh-all')
        elif args.retry_failed:
            command.append('--retry-failed')
        print('M3 STEP 1/2: collect authorized, CURRENT-ONLY DNS/RDAP/ASN/TLS metadata', flush=True)
        try:
            subprocess.run(command, cwd=ROOT, check=True)
        except subprocess.CalledProcessError as exc:
            parser.exit(1, f'Collector failed (exit {exc.returncode}); existing snapshots preserved.\n')
    else:
        print('M3 STEP 1/2: reusing saved snapshots; NO NETWORK', flush=True)
    print('M3 STEP 2/2: export and validate 5174 source rows', flush=True)
    report = make_package(args.input.resolve(), args.snapshots.resolve(), args.out_dir.resolve(), args.bao_project,
                          args.brand_kb.resolve() if args.brand_kb else None,
                          args.thinh_manifest.resolve() if args.thinh_manifest else None)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print('\nFILE FOR BAO: ' + str(Path(report['folder_path']) / 'infrastructure_features.csv'), flush=True)
    print('ZIP FOR BAO:  ' + report['zip_path'], flush=True)


if __name__ == '__main__':
    main()
