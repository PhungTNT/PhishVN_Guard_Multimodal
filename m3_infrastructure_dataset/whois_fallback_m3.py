#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""Optional supplemental WHOIS enrichment for RDAP failures; current-time only.

No web page content is fetched. This does not override RDAP nor backdate
historical infrastructure. Requires explicit --allow-network and python-whois.

Example:
  .\.venv\Scripts\python.exe -m pip install python-whois
  .\.venv\Scripts\python.exe .\whois_fallback_m3.py --allow-network --max-domains 40

Run exporter again after query to regenerate infrastructure_features.csv.
"""
from __future__ import annotations
import argparse
import copy
import json
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SNAPSHOTS = ROOT / 'data/processed/m3_live_snapshots.jsonl'
REPORT = ROOT / 'dist/m3_whois_fallback_report.json'


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def query_one(regdomain: str):
    from security.domain_info import query_whois_supplementary, validate_domain_name
    good, reason = validate_domain_name(regdomain)
    if not good:
        return {'is_available': False, 'error': str(reason)}
    return query_whois_supplementary(regdomain)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--query-domain', help=argparse.SUPPRESS)
    parser.add_argument('--allow-network', action='store_true')
    parser.add_argument('--max-domains', type=int, default=40, help='Cap WHOIS requests; 0=unlimited, not recommended')
    parser.add_argument('--delay', type=float, default=3.0)
    parser.add_argument('--timeout', type=float, default=15.0)
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    if args.query_domain:
        print(json.dumps(query_one(args.query_domain), ensure_ascii=False))
        return
    if not args.dry_run and not args.allow_network:
        parser.error('WHOIS traffic requires --allow-network on an authorized lab network')
    if args.delay < 1.0 or args.timeout <= 0 or args.max_domains < 0:
        parser.error('delay>=1, timeout>0, max-domains>=0 required')
    from collect_live_snapshots import read_snapshots
    from security.domain_info import validate_domain_name
    from filelock import FileLock
    with FileLock(str(SNAPSHOTS)+'.lock', timeout=0):
        latest, prior_lines = read_snapshots(SNAPSHOTS)
        by_regdomain = defaultdict(list)
        for host, snap in latest.items():
            rdap = snap.get('rdap') or {}
            supp = snap.get('whois_supplementary') or {}
            if (rdap.get('status') == 'success' and (rdap.get('registrar') or rdap.get('domain_age_days') is not None)):
                continue
            if supp.get('registrar') or supp.get('domain_age_days') is not None:
                continue
            regdomain = str(snap.get('registration_domain') or '').lower().strip().rstrip('.')
            if not regdomain or not validate_domain_name(regdomain)[0]:
                continue
            by_regdomain[regdomain].append((host, snap))
        domains = sorted(by_regdomain)
        info = {'unique_registered_domains_to_try': len(domains), 'hosts_eligible': sum(map(len,by_regdomain.values())),
                'previous_snapshot_lines': prior_lines, 'scope': 'CURRENT_ONLY; WHOIS supplementary, not RDAP or historical E3'}
        if args.dry_run:
            print(json.dumps(info, indent=2, ensure_ascii=False))
            return
        # Explicit opt-in; keep old immutable evidence.
        backup = SNAPSHOTS.with_name(SNAPSHOTS.name + '.before_whois.bak')
        if not backup.is_file():
            shutil.copy2(SNAPSHOTS, backup)
        try:
            import whois  # noqa:F401
        except ImportError:
            parser.error('python-whois not installed; run: .\\.venv\\Scripts\\python.exe -m pip install python-whois')
        attempted = success_domains = appended = 0
        errors = Counter()
        max_domains = args.max_domains if args.max_domains else len(domains)
        from collect_live_snapshots import ensure_jsonl_newline
        ensure_jsonl_newline(SNAPSHOTS)
        with SNAPSHOTS.open('a', encoding='utf-8', newline='\n') as dest:
            for regdomain in domains[:max_domains]:
                attempted += 1
                try:
                    proc = subprocess.run([sys.executable, str(Path(__file__).resolve()), '--query-domain', regdomain],
                                          text=True, capture_output=True, timeout=args.timeout, check=True)
                    answer = json.loads(proc.stdout)
                except subprocess.TimeoutExpired:
                    errors['WHOIS_TIMEOUT'] += 1
                    time.sleep(args.delay)
                    continue
                except (subprocess.CalledProcessError, json.JSONDecodeError) as exc:
                    errors[type(exc).__name__] += 1
                    time.sleep(args.delay)
                    continue
                registrar = answer.get('registrar')
                age = answer.get('domain_age_days')
                created = answer.get('creation_date')
                if not registrar and age is None:
                    errors[str(answer.get('error') or 'WHOIS_EMPTY')] += 1
                    time.sleep(args.delay)
                    continue
                success_domains += 1
                for host, old in by_regdomain[regdomain]:
                    now = utcnow()
                    new = copy.deepcopy(old)
                    new['queried_at'] = now
                    new['previous_snapshot_id'] = old.get('snapshot_id')
                    new['snapshot_id'] = host + '|' + now
                    new['upgrade_type'] = 'whois_supplementary_current'
                    new['scope'] = 'current_metadata_not_historical'
                    new['whois_supplementary'] = {
                        'status': 'success', 'is_available': True,
                        'registrar': registrar, 'creation_date': created,
                        'domain_age_days': age, 'source': 'traditional_whois_supplementary',
                        'registration_domain': regdomain, 'queried_at': now,
                    }
                    new.setdefault('component_collected_at', {})['whois'] = now
                    new.setdefault('component_source', {})['whois'] = 'live'
                    dest.write(json.dumps(new, ensure_ascii=False, separators=(',', ':'))+'\n')
                    appended += 1
                dest.flush()
                if attempted % 10 == 0:
                    print(f'WHOIS {attempted}/{min(max_domains,len(domains))}: success registered-domains={success_domains}, appended={appended}', flush=True)
                time.sleep(args.delay)
        report = {**info, 'attempted_registered_domains': attempted,
                  'success_registered_domains': success_domains, 'new_snapshot_rows': appended,
                  'errors': dict(errors), 'backup': str(backup)}
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n',encoding='utf-8')
        print(json.dumps(report, ensure_ascii=False, indent=2))

if __name__ == '__main__':
    main()
