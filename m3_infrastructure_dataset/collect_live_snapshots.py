#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Collect authorized, CURRENT-ONLY PhishVN M3 domain metadata (DNS/RDAP/ASN/TLS).

Windows PowerShell (each command separately):
  python collect_live_snapshots.py --allow-network --limit 20 --asn
  python collect_live_snapshots.py --allow-network --limit 0 --asn
  python collect_live_snapshots.py --allow-network --limit 0 --asn --retry-failed
  python collect_live_snapshots.py --allow-network --limit 0 --tls --upgrade-tls
  python collect_live_snapshots.py --allow-network --limit 0 --refresh-psl

No web page content or phishing URL paths are fetched. Check egress policy
of authorized lab before enabling TLS to arbitrary dataset hosts.
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
import os
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from filelock import FileLock, Timeout as FileLockTimeout

from feature_extractor import time_parse, validate_url
from security.domain_info import query_dns, query_rdap, validate_domain_name
from security.live_enrichment_v2 import (
    EXTRACTOR_VERSION, check_psl, collect_one, public_ip, query_tls_pinned,
    registration_domain, timestamp,
)


def targets_from_csv(path: Path) -> tuple[list[str], collections.Counter]:
    hosts: list[str] = []
    seen: set[str] = set()
    rejected = collections.Counter()
    with path.open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.DictReader(stream)
        if not {'id', 'url_norm'}.issubset(set(reader.fieldnames or [])) and not ('url' in (reader.fieldnames or [])):
            raise ValueError('Input CSV missing URL field')
        for row in reader:
            url = str(row.get('url_norm') or row.get('url') or '').strip()
            if not url:
                rejected['empty_url'] += 1
                continue
            if '://' not in url:
                url = 'http://' + url
            host, check = validate_url(url)
            if check != 'valid':
                rejected[check] += 1
                continue
            try:
                host = host.encode('idna').decode('ascii').lower().rstrip('.')
            except (UnicodeError, ValueError):
                rejected['invalid_idna'] += 1
                continue
            source_host = str(row.get('domain') or '').strip().lower().rstrip('.')
            if source_host:
                try:
                    source_host = source_host.encode('idna').decode('ascii')
                except (UnicodeError, ValueError):
                    rejected['invalid_source_idna'] += 1
                    continue
                if host != source_host:
                    rejected['source_domain_mismatch'] += 1
                    continue
            good, reason = validate_domain_name(host)
            if not good:
                rejected[reason or 'invalid_hostname'] += 1
                continue
            if host not in seen:
                seen.add(host)
                hosts.append(host)
    return hosts, rejected


def _prefer_newer(current: dict, candidate: dict) -> dict:
    prev_t = time_parse(str(current.get('queried_at') or ''))
    cand_t = time_parse(str(candidate.get('queried_at') or ''))
    if prev_t is None or cand_t is None:
        raise ValueError('Duplicate domain in snapshots requires valid queried_at on both records')
    if cand_t == prev_t:
        if candidate != current:
            raise ValueError('Conflicting snapshots share the same domain and timestamp')
        return current
    return candidate if cand_t > prev_t else current


def read_snapshots(path: Path) -> tuple[dict[str, dict], int]:
    if not path.exists():
        return {}, 0
    snapshots: dict[str, dict] = {}
    lines = 0
    with path.open(encoding='utf-8-sig') as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f'Invalid JSONL line {number}; preserve file and repair it: {exc}') from exc
            if not isinstance(record, dict):
                raise ValueError(f'JSONL line {number} is not an object')
            host = str(record.get('domain') or '').strip().lower().rstrip('.')
            if not host:
                raise ValueError(f'JSONL line {number} missing domain')
            if host in snapshots:
                snapshots[host] = _prefer_newer(snapshots[host], record)
            else:
                snapshots[host] = record
            lines += 1
    return snapshots, lines


def repair_incomplete_last_line(path: Path) -> Path | None:
    """Repair only a torn final JSONL record, retaining a full byte backup.

    Never hide a malformed *middle* record; that requires manual inspection.
    Requires the collector to be stopped (single writer) before invocation.
    """
    if not path.is_file():
        return None
    raw = path.read_bytes()
    if not raw.strip():
        return None
    lines = raw.splitlines(keepends=True)
    nonblank = [(i, data) for i, data in enumerate(lines) if data.strip()]
    if not nonblank:
        return None
    for i, data in nonblank[:-1]:
        try:
            doc = json.loads(data)
            if not isinstance(doc, dict) or not doc.get('domain'):
                raise ValueError('not a domain record')
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f'Cannot auto-repair: invalid middle JSONL line {i+1}: {exc}') from exc
    last_i, last = nonblank[-1]
    try:
        doc = json.loads(last)
        if not isinstance(doc, dict) or not doc.get('domain'):
            raise ValueError('not a domain record')
    except (ValueError, UnicodeDecodeError):
        # Never remove a valid record merely because its final newline is absent.
        backup = path.with_name(path.name + '.before-tail-repair.bak')
        if backup.exists():
            raise ValueError(f'Tail repair backup exists; move it first: {backup}')
        shutil.copy2(path, backup)
        tmp = path.with_name(path.name + '.repaired.tmp')
        with tmp.open('wb') as output:
            output.write(b''.join(lines[:last_i]))
            output.flush()
            os.fsync(output.fileno())
        os.replace(tmp, path)
        return backup
    return None


def ensure_jsonl_newline(path: Path) -> None:
    """Append newline after an existing valid unterminated JSONL record.

    Call only after read_snapshots validates every record and with no other
    writer running, otherwise the next append can concatenate two JSON docs.
    """
    if not path.is_file() or path.stat().st_size == 0:
        return
    with path.open('rb') as f:
        f.seek(-1, os.SEEK_END)
        last = f.read(1)
    if last not in (b'\n', b'\r'):
        with path.open('ab') as f:
            f.write(b'\n')
            f.flush()
            os.fsync(f.fileno())


def is_legacy(row: dict) -> bool:
    """Only v1/v2.0 records need a legacy refresh, not all older v2.1 PSL snapshots."""
    version = str(row.get('collector_version') or '')
    method = str(row.get('registration_domain_method') or '')
    return (not version or version.startswith('linh-m3-live-collector-1.')
            or version.startswith('linh-m3-live-collector-2.0.')
            or method == 'limited_suffix_fallback')


def merge_retry(old: dict, new: dict) -> dict:
    """Retain previously successful metadata if a retry hits a transient error.

    A real NXDOMAIN/new no-answer is not a transient error; it wins. All
    inherited observations retain their original component timestamp.
    """
    out = dict(new)
    new_t = str(new.get('queried_at') or '')
    old_t = str(old.get('queried_at') or '')
    timestamps = dict(new.get('component_collected_at') or {})
    previous_times = old.get('component_collected_at') or {}
    retained = {}
    sources = dict(new.get('component_source') or {})
    for key in ('dns', 'rdap', 'network', 'tls'):
        a = old.get(key) or {}
        b = new.get(key) or {}
        old_status = str(a.get('status') or '')
        new_status = str(b.get('status') or '')
        disabled_by_this_run = (
            new_status == 'skipped'
            and str(b.get('error') or '') in ('ASN_DISABLED', 'TLS_DISABLED')
        )
        dns_temporarily_unavailable = (new.get('dns') or {}).get('status') in {'timeout', 'error'}
        upstream_transient = (
            key in {'network', 'tls'} and new_status == 'skipped'
            and str(b.get('error') or '') in ('NO_GLOBAL_PUBLIC_IP', 'NO_GLOBAL_PUBLIC_IPV4')
            and dns_temporarily_unavailable
        )
        # A retry of DNS/RDAP/ASN must not erase a verified TLS observation
        # when --tls was omitted; likewise, --tls alone must not erase ASN.
        if (old_status in {'success', 'partial'}
                and (new_status in {'timeout', 'error', 'rate_limited'}
                     or disabled_by_this_run or upstream_transient)):

            out[key] = a
            timestamps[key] = previous_times.get(key) or old_t
            sources[key] = 'retained_previous_success'
            retained[key] = {'new_status': new_status, 'new_error': b.get('error'),
                             'preserved_from': old.get('snapshot_id'),
                             'reason': 'not_requested_this_run' if disabled_by_this_run else 'transient_failure'}
        else:
            timestamps[key] = timestamps.get(key) or (new_t if new_status and new_status != 'skipped' else None)
    out['component_collected_at'] = timestamps
    out['component_source'] = sources
    out['previous_snapshot_id'] = old.get('snapshot_id')
    out['upgrade_type'] = 'retry_transient'
    if retained:
        out['retry_error_evidence'] = retained
        out['retained_components'] = sorted(retained)
    return out


def retryable(row: dict, *, tls: bool = False) -> bool:
    if row.get('source') == 'unavailable':
        return True
    for key in ('dns', 'rdap', 'network'):
        status = str((row.get(key) or {}).get('status') or '').lower()
        if status in {'timeout', 'rate_limited', 'error', 'partial'}:
            return True
    if tls and (row.get('tls') or {}).get('status') in {'timeout', 'error'}:
        return True
    if (row.get('network') or {}).get('status') == 'success' and (row.get('network') or {}).get('org_lookup_error'):
        return True
    return False


def needs_tls_upgrade(row: dict) -> bool:
    return (row.get('tls') or {}).get('status') in (None, 'skipped', 'timeout', 'error')


def upgrade_tls(host: str, old: dict, timeout: float) -> dict:
    """Requery DNS for fresh public IP, update TLS only, preserve old provenance."""
    dns_new = query_dns(host, timeout=timeout)
    ips = ([str(ip) for ip in dns_new.get('a', []) if public_ip(str(ip))]
           or [str(ip) for ip in dns_new.get('aaaa', []) if public_ip(str(ip))])
    tls = query_tls_pinned(host, ips[0], timeout=timeout) if ips else {
        'status': 'skipped', 'error': 'NO_GLOBAL_PUBLIC_IP'}
    ts = timestamp()
    out = dict(old)
    origin = str(old.get('queried_at') or '')
    times = dict(old.get('component_collected_at') or {})
    for key in ('dns', 'rdap', 'network'):
        times.setdefault(key, origin)
    times['tls'] = ts if ips else None
    sources = dict(old.get('component_source') or {})
    sources['tls'] = 'live' if ips else 'not_collected'
    # Keep the older DNS/RDAP/ASN dataset clearly timestamped; add the DNS
    # preflight as separate evidence, not a backdated or overwritten response.
    out.update(
        queried_at=ts, snapshot_id=f'{host}|{ts}',
        collector_version=EXTRACTOR_VERSION, scope='current_metadata_not_historical',
        tls=tls, tls_preflight_dns=dns_new, component_collected_at=times,
        component_source=sources, tls_preflight_dns_at=ts,
        previous_snapshot_id=old.get('snapshot_id'),
        upgrade_type='tls_only',
    )
    return out


def needs_psl_refresh(host: str, old: dict) -> bool:
    """Correct snapshots with a missing/non-PSL or incorrect registration key."""
    registered, method = registration_domain(host)
    rdap = old.get('rdap') or {}
    return (old.get('registration_domain') != registered
            or old.get('registration_domain_method') != method
            or rdap.get('queried_registration_domain') != registered)


def upgrade_psl(host: str, old: dict, timeout: float) -> dict:
    """Fix registered-domain provenance; requery RDAP ONLY if key changed.

    Preserve old DNS/ASN/TLS, with separate original component timestamps.
    A 404 remains missing, never evidence that a domain isn't registered.
    """
    new_domain, method = registration_domain(host)
    previous_domain = str((old.get('rdap') or {}).get('queried_registration_domain')
                          or old.get('registration_domain') or '')
    old_rdap = old.get('rdap') or {}
    origin = str(old.get('queried_at') or '')
    ts = timestamp()
    times = dict(old.get('component_collected_at') or {})
    for part in ('dns', 'rdap', 'network'):
        times.setdefault(part, origin if old.get(part) is not None else None)
    if old.get('tls') is not None:
        times.setdefault('tls', origin if (old.get('tls') or {}).get('status') != 'skipped' else None)
    changed = bool(new_domain and new_domain != previous_domain)
    requery = bool(new_domain and (changed or not old_rdap))
    if new_domain is None:
        rdap = {'status':'skipped', 'error':'UNKNOWN_REGISTRABLE_DOMAIN',
                'queried_registration_domain':None,
                'registration_domain_method':method}
        times['rdap'] = None
    elif requery:
        rdap = query_rdap(new_domain, timeout=timeout)
        rdap['queried_registration_domain'] = new_domain
        rdap['registration_domain_method'] = method
        if rdap.get('status') == 'not_found':
            rdap['interpretation'] = '404_NOT_PROOF_OF_UNREGISTERED_DOMAIN_OR_NO_RDAP_SUPPORT'
        times['rdap'] = ts
    else:
        rdap = dict(old_rdap)
        rdap['queried_registration_domain'] = new_domain
        rdap['registration_domain_method'] = method
        if rdap.get('status') == 'not_found':
            rdap['interpretation'] = '404_NOT_PROOF_OF_UNREGISTERED_DOMAIN_OR_NO_RDAP_SUPPORT'
    out = dict(old)
    out.update(
        snapshot_id=f'{host}|{ts}', queried_at=ts,
        collector_version=EXTRACTOR_VERSION,
        source='live' if old.get('source') == 'live' else old.get('source','unavailable'),
        scope='current_metadata_not_historical',
        registration_domain=new_domain, registration_domain_method=method,
        rdap=rdap, component_collected_at=times,
        previous_snapshot_id=old.get('snapshot_id'),
        previous_registration_domain=previous_domain or None,
        upgrade_type='psl_rdap_requery' if requery else 'psl_metadata_only',
    )
    return out


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--input', type=Path, default=Path('input/phishvn_balanced_reference.csv'))
    p.add_argument('--out', type=Path, default=Path('data/processed/m3_live_snapshots.jsonl'))
    p.add_argument('--limit', type=int, default=20, help='New/eligible unique hosts this run; 0=all')
    p.add_argument('--timeout', type=float, default=3.0)
    p.add_argument('--delay', type=float, default=2.0, help='Seconds between hosts; default 2')
    p.add_argument('--allow-network', action='store_true', help='Required: acknowledge permission/lab network')
    p.add_argument('--asn', action='store_true', help='Use HTTPS RIPEstat for ASN (not legacy HTTP ip-api)')
    p.add_argument('--tls', action='store_true', help='Verified TLS handshake on 443 to DNS-pinned public IP')
    p.add_argument('--all', action='store_true', help='ASN plus TLS; only in authorized lab')
    p.add_argument('--retry-failed', action='store_true', help='Requery entries with transient errors')
    p.add_argument('--refresh-all', action='store_true', help='Requery every valid unique host, append new CURRENT-ONLY snapshots (can take a long time)')
    p.add_argument('--upgrade-tls', action='store_true', help='Enrich saved entries lacking TLS; preserve prior DNS/RDAP/ASN')
    p.add_argument('--refresh-legacy', action='store_true', help='Requery v1 saved entries using new registered-domain RDAP and HTTPS ASN')
    p.add_argument('--dry-run', action='store_true', help='Show workload only; no network traffic')
    p.add_argument('--repair-tail', action='store_true', help='Back up and remove only a malformed final JSONL line')
    p.add_argument('--refresh-psl', action='store_true', help='Fix wrong PSL/registered-domain on existing records; requery RDAP only if key changed')
    args = p.parse_args()
    if not args.allow_network and not args.dry_run:
        p.error('Network access is opt-in: add --allow-network only in authorized lab/VM')
    if args.limit < 0 or args.timeout <= 0 or args.delay < 1:
        p.error('--limit>=0, --timeout>0 and --delay>=1 required (rate limiting)')
    if sum(bool(x) for x in (args.upgrade_tls, args.retry_failed, args.refresh_legacy, args.refresh_psl, args.refresh_all)) > 1:
        p.error('Choose at most one of --upgrade-tls, --retry-failed, --refresh-legacy, --refresh-psl, --refresh-all')
    if args.upgrade_tls and not (args.tls or args.all):
        p.error('--upgrade-tls requires --tls or --all')
    if not args.input.is_file():
        p.error(f'CSV not found: {args.input}')
    try:
        check_psl()
    except (RuntimeError, ImportError) as exc:
        p.error(str(exc))

    hosts, rejected = targets_from_csv(args.input)
    if args.dry_run:
        return _run_collection(args, hosts, rejected)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    try:
        # The exporter takes the *same* OS-level lock: no half-written JSONL
        # or mismatched CSV/snapshot copied during a running collector.
        with FileLock(str(args.out) + '.lock', timeout=0):
            return _run_collection(args, hosts, rejected)
    except FileLockTimeout:
        p.error('M3_SNAPSHOT_LOCKED: collector/export already running; stop it before restarting')


def _run_collection(args, hosts: list[str], rejected: collections.Counter) -> None:
    if args.repair_tail and not args.dry_run:
        backup = repair_incomplete_last_line(args.out)
        if backup:
            print(f'JSONL tail recovered; full original backed up to {backup}', flush=True)
    stored, total_lines = read_snapshots(args.out)
    if args.refresh_all:
        eligible = list(hosts)
    elif args.upgrade_tls:
        eligible = [h for h in hosts if h in stored and needs_tls_upgrade(stored[h])]
    elif args.retry_failed:
        eligible = [h for h in hosts if h not in stored or retryable(stored[h], tls=bool(args.tls or args.all))]
    elif args.refresh_legacy:
        eligible = [h for h in hosts if h in stored and is_legacy(stored[h])]
    elif args.refresh_psl:
        eligible = [h for h in hosts if h in stored and needs_psl_refresh(h, stored[h])]
    else:
        eligible = [h for h in hosts if h not in stored]
    selected = eligible[:args.limit] if args.limit else eligible
    print(json.dumps({'collector': EXTRACTOR_VERSION, 'unique_hosts': len(hosts),
                      'saved_unique_hosts': len(stored), 'saved_lines': total_lines,
                      'selected': len(selected), 'skipped_csv_rows': dict(rejected),
                      'mode': 'refresh_all' if args.refresh_all else 'upgrade_tls' if args.upgrade_tls else 'retry_failed' if args.retry_failed else 'refresh_legacy' if args.refresh_legacy else 'refresh_psl' if args.refresh_psl else 'new',
                      'warning': 'CURRENT_ONLY; NOT HISTORICAL E3; NO WEB CONTENT FETCH'},
                     ensure_ascii=False, indent=2), flush=True)
    if args.dry_run:
        print('DRY RUN: no network queries or file writes', flush=True)
        return
    args.out.parent.mkdir(parents=True, exist_ok=True)
    ensure_jsonl_newline(args.out)
    status_counts: collections.Counter = collections.Counter()
    lookup_cache: dict = {}
    saved = 0
    try:
        with args.out.open('a', encoding='utf-8', newline='\n') as output:
            for idx, host in enumerate(selected, 1):
                try:
                    if args.upgrade_tls:
                        snap = upgrade_tls(host, stored[host], args.timeout)
                    elif args.refresh_psl:
                        snap = upgrade_psl(host, stored[host], args.timeout)
                    else:
                        snap = collect_one(host, timeout=args.timeout,
                                           asn=args.asn or args.all, tls=args.tls or args.all,
                                           lookup_cache=lookup_cache)
                        if (args.retry_failed or args.refresh_all) and host in stored:
                            snap = merge_retry(stored[host], snap)
                except Exception as exc:
                    ts = timestamp()
                    snap = {'domain': host, 'snapshot_id': f'{host}|{ts}', 'queried_at': ts,
                            'source': 'unavailable', 'collector_version': EXTRACTOR_VERSION,
                            'scope': 'current_metadata_not_historical',
                            'error': f'{type(exc).__name__}: {str(exc)[:150]}'}
                # Preserve progress after Ctrl-C and exceptions; record retries as
                # appended versions rather than altering older immutable evidence.
                output.write(json.dumps(snap, ensure_ascii=False, default=str) + '\n')
                output.flush()
                saved += 1
                status_counts[f"dns/{(snap.get('dns') or {}).get('status', 'n/a')}"] += 1
                status_counts[f"rdap/{(snap.get('rdap') or {}).get('status', 'n/a')}"] += 1
                status_counts[f"asn/{(snap.get('network') or {}).get('status', 'n/a')}"] += 1
                status_counts[f"tls/{(snap.get('tls') or {}).get('status', 'n/a')}"] += 1
                if idx % 10 == 0 or idx == len(selected):
                    print(f'Saved {idx}/{len(selected)}; last={host}; file={args.out}', flush=True)
                # PSL metadata-only corrections don't contact providers; avoid
                # waiting 2 seconds for thousands of records with no network IO.
                if idx != len(selected) and (not args.refresh_psl or snap.get('upgrade_type') == 'psl_rdap_requery'):
                    time.sleep(args.delay)
    except KeyboardInterrupt:
        print('Ctrl+C: existing JSONL progress preserved. Rerun to resume.', flush=True)
        sys.exit(130)
    print(json.dumps({'new_records': saved, 'status_counts_this_run': dict(status_counts),
                      'snapshot_path': str(args.out)}, ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    main()
