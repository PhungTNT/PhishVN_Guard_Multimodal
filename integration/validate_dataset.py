"""ViPhish-MM manifest validation for M2/M3/M4 handover.

Does NOT open target websites; validates only already collected, authorized data.
CSV required: sample_id,url,label,split,dom_path,screenshot_path,observed_at
Optional: feature_path,cloaking_label,source.  Paths must remain under --data-root.
"""
from __future__ import annotations
import argparse
import csv
import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

REQUIRED = {'sample_id','url','label','split','dom_path','screenshot_path','observed_at'}
LABELS = {'phishing','legitimate','uncertain'}
SPLITS = {'train','val','test'}


def registered_domain(host: str) -> str:
    # This deliberately *is not* a Public Suffix List implementation.
    # Requires exact hostname isolation; use tldextract with pinned PSL for publication.
    return host.lower().rstrip('.')


def inspect_manifest(csv_path: Path, data_root: Path) -> dict:
    root = data_root.resolve()
    problems = []
    counts = Counter()
    domains = {}
    ids = set()
    rows = []
    with csv_path.open(encoding='utf-8-sig',newline='') as file:
        reader = csv.DictReader(file)
        missing = REQUIRED - set(reader.fieldnames or [])
        if missing:
            return {'ok':False,'samples':0,'errors':[f'Missing columns: {sorted(missing)}'],'counts':{}}
        for line,row in enumerate(reader,start=2):
            rows.append(row)
            id_ = (row['sample_id'] or '').strip()
            if not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',id_):
                problems.append(f'line {line}: invalid sample_id')
            if id_ in ids: problems.append(f'line {line}: duplicate sample_id {id_}')
            ids.add(id_)
            lab = (row['label'] or '').strip().lower()
            split = (row['split'] or '').strip().lower()
            if lab not in LABELS: problems.append(f'line {line}: invalid label {lab!r}')
            if split not in SPLITS: problems.append(f'line {line}: invalid split {split!r}')
            counts[f'label:{lab}']+=1
            counts[f'split:{split}']+=1
            try:
                u=urlsplit((row['url'] or '').strip())
                if u.scheme not in ('http','https') or not u.hostname or u.username or u.password:
                    raise ValueError('URL must have an HTTP(S) hostname and no credentials')
                host=registered_domain(u.hostname)
                if host in domains and split!=domains[host]:
                    problems.append(f'line {line}: hostname leakage {host} across {domains[host]} and {split}')
                else: domains[host]=split
            except ValueError as exc:
                problems.append(f'line {line}: invalid URL ({exc})')
            try: datetime.fromisoformat((row['observed_at'] or '').strip().replace('Z','+00:00'))
            except ValueError: problems.append(f'line {line}: observed_at must be ISO-8601')
            for name in ['dom_path','screenshot_path']+(['feature_path'] if 'feature_path' in row else []):
                relative=(row.get(name) or '').strip()
                if not relative:
                    if name != 'feature_path': problems.append(f'line {line}: {name} missing')
                    continue
                target=(root/relative).resolve()
                if not target.is_relative_to(root):
                    problems.append(f'line {line}: {name} escapes data root')
                elif not target.is_file():
                    problems.append(f'line {line}: {name} not found: {relative}')
                elif target.stat().st_size == 0:
                    problems.append(f'line {line}: {name} empty: {relative}')
    return {'ok':not problems, 'samples':len(rows), 'counts':dict(sorted(counts.items())),
            'distinct_hosts':len(domains), 'errors':problems,
            'limitations':['Split leakage checked by exact host only, not eTLD+1; pin PSL for final study.',
                           'This is structural validation, not label-quality or model-performance verification.']}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest',required=True,type=Path)
    p.add_argument('--data-root',required=True,type=Path)
    p.add_argument('--out',type=Path)
    a=p.parse_args()
    r=inspect_manifest(a.manifest,a.data_root)
    result=json.dumps(r,ensure_ascii=False,indent=2)
    print(result)
    if a.out:
        a.out.parent.mkdir(parents=True,exist_ok=True)
        a.out.write_text(result,encoding='utf-8')
    raise SystemExit(0 if r['ok'] else 1)

if __name__=='__main__':main()
