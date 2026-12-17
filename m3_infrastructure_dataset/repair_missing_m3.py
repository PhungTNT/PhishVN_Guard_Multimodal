#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Repair recoverable M3 metadata without fabricating missing values.

Uses current persisted JSONL snapshots. Optional retry calls the existing M3
collector for transient DNS/RDAP/ASN/TLS errors; country backfill queries only
public IPs already observed in snapshots. Country is IP GeoIP, NOT registrant
country. POST-observation snapshots must never be used as historical E3 evidence.
"""
from __future__ import annotations

import argparse
import copy
import csv
import ipaddress
import json
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'data/processed/m3_live_snapshots.jsonl'
CACHE = ROOT / 'data/processed/m3_country_cache.json'
REPORT = ROOT / 'dist/m3_missing_report.json'
SOURCE_NAME = {'ripe': 'RIPEstat MaxMind GeoLite', 'freeipapi': 'FreeIPAPI GeoIP'}


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def country_code(value):
    return value.upper() if isinstance(value, str) and len(value) == 2 and value.isascii() and value.isalpha() else None


def public_ip(value):
    try:
        return ipaddress.ip_address(value).is_global
    except (ValueError, TypeError):
        return False


def candidate_ip(record):
    network = record.get('network') or {}
    dns = record.get('dns') or {}
    candidates = [network.get('country_ip'), network.get('query_ip')]
    for typ in ('a', 'aaaa'):
        if isinstance(dns.get(typ), list):
            candidates.extend(dns[typ])
    return next((str(ip) for ip in candidates if public_ip(ip)), None)


def read_latest(path):
    from collect_live_snapshots import read_snapshots
    return read_snapshots(path)


def parse_ripe_country(data):
    """Handle documented located_resources and avoid guessing conflicting codes."""
    codes = set()
    for resource in (data.get('located_resources') or []):
        if not isinstance(resource, dict):
            continue
        for loc in (resource.get('locations') or []):
            if isinstance(loc, dict):
                code = country_code(loc.get('country'))
                if code:
                    codes.add(code)
    return next(iter(codes)) if len(codes) == 1 else None


class ProviderLimit(Exception):
    pass


class LookupClient:
    def __init__(self, timeout, delay):
        import httpx
        self.httpx = httpx
        self.client = httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False,
                                   headers={'Accept': 'application/json', 'User-Agent': 'PhishVN-M3-Research/1.0'})
        self.delay = max(delay, 1.2)
        self.last_call = 0.0
        self.queries = Counter()

    def close(self):
        self.client.close()

    def _get(self, name, url, params=None):
        remaining = self.delay - (time.monotonic() - self.last_call)
        if remaining > 0:
            time.sleep(remaining)
        self.last_call = time.monotonic()
        self.queries[name] += 1
        with self.client.stream('GET', url, params=params) as resp:
            if resp.status_code == 429:
                raise ProviderLimit(f'{name}: HTTP 429, rate limited')
            if resp.status_code in (401, 402, 403):
                raise ProviderLimit(f'{name}: HTTP {resp.status_code}, provider access denied/quota')
            if resp.status_code != 200:
                raise RuntimeError(f'{name}: HTTP {resp.status_code}')
            raw = bytearray()
            for chunk in resp.iter_bytes(chunk_size=8192):
                if len(raw) + len(chunk) > 1_000_000:
                    raise ValueError(f'{name}: JSON too large')
                raw.extend(chunk)
        return json.loads(raw)

    def query(self, ip):
        """RIPE GeoLite first, public FreeIPAPI fallback. Never follow redirects."""
        errors = []
        try:
            obj = self._get('ripe', 'https://stat.ripe.net/data/maxmind-geo-lite/data.json', {'resource': ip})
            if isinstance(obj, dict) and isinstance(obj.get('data'), dict):
                country = parse_ripe_country(obj['data'])
                if country:
                    return {'country': country, 'source': SOURCE_NAME['ripe']}, errors
            errors.append('ripe: no unique country')
        except ProviderLimit as exc:
            errors.append(str(exc))
        except Exception as exc:
            errors.append(f'ripe: {type(exc).__name__}: {str(exc)[:90]}')
        try:
            # Validated canonical public IP, appended only as a path segment.
            safe_ip = str(ipaddress.ip_address(ip))
            obj = self._get('freeipapi', 'https://free.freeipapi.com/api/v1/json/' + safe_ip)
            if isinstance(obj, dict):
                response_ip = obj.get('ipAddress') or safe_ip
                try:
                    matches = ipaddress.ip_address(response_ip) == ipaddress.ip_address(safe_ip)
                except (ValueError, TypeError):
                    matches = False
                if matches:
                    country = country_code(obj.get('countryCode'))
                    if country:
                        return {'country': country, 'source': SOURCE_NAME['freeipapi']}, errors
            errors.append('freeipapi: no matching country')
        except ProviderLimit:
            raise
        except Exception as exc:
            errors.append(f'freeipapi: {type(exc).__name__}: {str(exc)[:90]}')
        return None, errors


def load_cache():
    if not CACHE.exists():
        return {}
    obj = json.loads(CACHE.read_text(encoding='utf-8'))
    if not isinstance(obj, dict):
        raise ValueError('Invalid IP cache format')
    return {ip: record for ip, record in obj.items()
            if public_ip(ip) and isinstance(record, dict) and country_code(record.get('country'))}


def write_cache(cache):
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    temp = CACHE.with_name(CACHE.name + '.tmp')
    temp.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding='utf-8')
    temp.replace(CACHE)


def append_country(record, ip, data):
    result = copy.deepcopy(record)
    now = utcnow()
    result['queried_at'] = now
    result['snapshot_id'] = str(record['domain']) + '|' + now
    result['previous_snapshot_id'] = record.get('snapshot_id')
    result['upgrade_type'] = 'country_geoip_backfill'
    result['source'] = 'live'
    net = result.setdefault('network', {})
    net.update({'country': data['country'], 'country_source': data['source'],
                'country_status': 'success', 'country_error': None,
                'country_ip': ip, 'country_collected_at': now})
    result.setdefault('component_source', {})['country'] = 'live'
    result.setdefault('component_collected_at', {})['country'] = now
    return result


def count_csv():
    csv_path = ROOT / 'dist/LINH_TO_BAO_M3_REBUILT/infrastructure_features.csv'
    with csv_path.open(encoding='utf-8-sig', newline='') as stream:
        data = list(csv.DictReader(stream))
    if len(data) != 5174:
        raise ValueError(f'Expected 5174 rows, found {len(data)}')
    codes = sum(bool(country_code(r.get('country'))) for r in data)
    by_label = defaultdict(Counter)
    for row in data:
        label = row.get('label') or 'unknown'
        by_label[label]['rows'] += 1
        if country_code(row.get('country')):
            by_label[label]['with_country'] += 1
        if str(row.get('has_infra')) in ('1', '1.0'):
            by_label[label]['with_infrastructure'] += 1
    raw = ['country', 'registrar', 'asn', 'as_org', 'ca_name', 'domain_age_days',
           'dns_ttl', 'cert_age_days', 'dns_a_count', 'dns_ns_count', 'dns_mx_count']
    # Count empty values but not zero: 0 DNS records is a valid observation.
    def missing_value(row, field):
        value = str(row.get(field) or '').strip()
        if value == '':
            return True
        if field in ('domain_age_days', 'dns_ttl', 'cert_age_days'):
            # Exported M3 numeric model columns encode unknown as -1.0.
            try:
                return float(value) < 0
            except ValueError:
                return True
        return False
    missing = {field: sum(missing_value(r, field) for r in data) for field in raw}
    status = {field: dict(Counter(r.get(field) or '' for r in data)) for field in
              ('dns_status', 'rdap_status', 'asn_status', 'ca_status')}
    return {'csv_rows': len(data), 'countries_filled': codes,
            'with_infrastructure': sum(str(r.get('has_infra')) in ('1', '1.0') for r in data),
            'by_label': {k:dict(v) for k,v in by_label.items()},
            'missing_values': missing, 'statuses': status,
            'csv_path': str(csv_path),
            'zip_path': str(ROOT/'dist/LINH_TO_BAO_M3_REBUILT.zip')}


def process(args):
    if not args.dry_run and not args.allow_network:
        raise ValueError('Use --allow-network for authorized DNS and IP geolocation queries')
    if not SOURCE.is_file():
        raise FileNotFoundError(f'Missing snapshots: {SOURCE}')
    from filelock import FileLock
    lock = FileLock(str(SOURCE) + '.lock', timeout=0)
    if args.retry_failed and not args.dry_run:
        candidates = [ROOT/'input/phishvn_balanced_reference.csv', ROOT/'input/reference.csv',
                      ROOT/'input_handover/phishvn_balanced_reference.csv']
        reference = next((p for p in candidates if p.is_file()), None)
        if reference is None:
            raise FileNotFoundError('Cannot locate source reference CSV; use --without --retry-failed or copy reference to input/')
        command = [sys.executable, 'collect_live_snapshots.py', '--input', str(reference),
                   '--out', str(SOURCE), '--limit', '0', '--all', '--retry-failed', '--allow-network',
                   '--timeout', str(args.timeout), '--delay', str(max(1.0, args.delay))]
        print('Retrying transient DNS/RDAP/ASN/TLS errors only...', flush=True)
        subprocess.run(command, cwd=ROOT, check=True)
    with lock:
        latest, total = read_latest(SOURCE)
        cache = load_cache()
        todo = []
        no_ip = 0
        for host, snap in sorted(latest.items()):
            net = snap.get('network') or {}
            if country_code(net.get('country')):
                continue
            ip = candidate_ip(snap)
            if not ip:
                no_ip += 1
                continue
            todo.append((host, ip, snap))
        info = {'snapshot_lines': total, 'unique_hosts': len(latest),
                'hosts_needing_country_with_public_ip': len(todo),
                'hosts_without_public_ip': no_ip,
                'unique_ips_to_lookup': len({ip for _, ip, _ in todo})}
        print(json.dumps(info, ensure_ascii=False, indent=2), flush=True)
        if args.dry_run:
            return info
        # Non-destructive backup before appending anything.
        backup = SOURCE.with_name(SOURCE.name + '.before_geoip.bak')
        if not backup.exists():
            shutil.copy2(SOURCE, backup)
        # Attempt each unique IP once, and cache successful lookups permanently.
        client = LookupClient(args.timeout, args.delay)
        result_by_ip = {ip: {'country': row['country'], 'source': row['source']}
                        for ip, row in cache.items()}
        failures = Counter()
        new_snapshot_count = 0
        stop = False
        from collect_live_snapshots import ensure_jsonl_newline
        ensure_jsonl_newline(SOURCE)
        max_new = args.max_lookups
        attempted_new = 0
        try:
            with SOURCE.open('a', encoding='utf-8', newline='\n') as target:
                for idx, (host, ip, snap) in enumerate(todo):
                    if ip not in result_by_ip:
                        if max_new and attempted_new >= max_new:
                            failures['limit_reached'] += 1
                            continue
                        attempted_new += 1
                        try:
                            found, messages = client.query(ip)
                        except ProviderLimit as exc:
                            failures['provider_rate_limited'] += 1
                            print(str(exc) + '; stop this run safely', flush=True)
                            stop = True
                            break
                        if found:
                            result_by_ip[ip] = found
                            cache[ip] = {**found, 'checked_at': utcnow()}
                            write_cache(cache)
                        else:
                            failures[' | '.join(messages)[:200] or 'provider_unavailable'] += 1
                            result_by_ip[ip] = None
                    found = result_by_ip[ip]
                    if not found:
                        continue
                    enriched = append_country(snap, ip, found)
                    target.write(json.dumps(enriched, ensure_ascii=False, separators=(',', ':')) + '\n')
                    target.flush()
                    new_snapshot_count += 1
                    if new_snapshot_count % 50 == 0:
                        print(f'Country saved {new_snapshot_count}; last={host} => {found["country"]}', flush=True)
        finally:
            client.close()
    print('Exporting 5174 rows (offline) ...', flush=True)
    # Always run exporter, including when no country could be acquired.
    subprocess.run([sys.executable, 'run_m3_for_bao.py'], cwd=ROOT, check=True)
    report = count_csv()
    report.update(info)
    report.update({'country_snapshots_appended': new_snapshot_count,
                   'geoip_queries': dict(client.queries),
                   'lookup_errors': dict(failures), 'rate_limited': stop,
                   'backup_path': str(backup),
                   'not_historical_e3': True,
                   'note': 'Null means not observed; IP geolocation is current, not a historical domain/owner country'})
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    # Exporter ran first; update ZIP to include report + validated checksums by rebuilding.
    subprocess.run([sys.executable, 'run_m3_for_bao.py'], cwd=ROOT, check=True)
    print('FINAL REPORT:', json.dumps({'rows': report['csv_rows'], 'country': report['countries_filled'],
                                     'with_infrastructure': report['with_infrastructure'],
                                     'remaining_missing': report['missing_values'],
                                     'zip': report['zip_path']}, ensure_ascii=False, indent=2), flush=True)
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--allow-network', action='store_true')
    ap.add_argument('--retry-failed', action='store_true', help='Optional retry for recoverable DNS/RDAP/TLS/ASN errors')
    ap.add_argument('--timeout', type=float, default=8.0)
    ap.add_argument('--delay', type=float, default=1.3, help='At least 1.2 sec per GeoIP provider request')
    ap.add_argument('--max-lookups', type=int, default=0, help='0=all unique IPs, >0 to limit live requests')
    ap.add_argument('--dry-run', action='store_true', help='No network and no writes; show remaining workload')
    args = ap.parse_args()
    if args.timeout <= 0 or args.delay < 1.2 or args.max_lookups < 0:
        ap.error('timeout>0, delay>=1.2, max-lookups>=0 required')
    try:
        process(args)
    except Exception as exc:
        print(f'ERROR: {type(exc).__name__}: {exc}', file=sys.stderr)
        raise SystemExit(1)


if __name__ == '__main__':
    main()
