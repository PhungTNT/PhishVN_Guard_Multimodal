"""Safer, auditable CURRENT-only infrastructure metadata collection.

No HTTP requests to URL paths, JS execution, or form submissions. Domain
registration lookup is performed against the *registrable* domain (PSL),
while DNS and TLS are scoped to the exact hostname. IP for TLS is pinned
from the already-checked DNS answer to avoid a second DNS resolution.

Network egress controls in an authorized lab remain necessary. Results must
not be used as a historical as-of observation from an older PhishVN sample.
"""
from __future__ import annotations

import copy
import ipaddress
import json
import socket
import ssl
import time
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

import httpx

from cryptography import x509
from cryptography.x509.oid import NameOID

from security.domain_info import query_dns, query_rdap, validate_domain_name

try:
    import tldextract
except ImportError:
    tldextract = None  # Collection fails closed; no misleading two-label fallback.

EXTRACTOR_VERSION = 'linh-m3-live-collector-2.3.0'
MAX_PROVIDER_BYTES = 262_144
RIPESTAT_BASE = 'https://stat.ripe.net/data/'


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except (ValueError, TypeError):
        return False


@lru_cache(maxsize=1)
def _psl_extractor():
    """One offline PSL parser per process; never fetch PSL from the network."""
    if tldextract is None:
        raise RuntimeError(
            'MISSING_TLDEXTRACT: install with python -m pip install '
            '"tldextract>=5.1,<6" before collecting. '
            'No fallback to incorrect two-label domain parsing.'
        )
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def registration_domain(host: str) -> tuple[str | None, str]:
    """Compute registered domain using tldextract's bundled Public Suffix List."""
    good, _ = validate_domain_name(host)
    if not good:
        return None, 'invalid_host'
    ext = _psl_extractor()(host.lower().rstrip('.'))
    if ext.domain and ext.suffix:
        registered = f'{ext.domain}.{ext.suffix}'.lower()
        # The parser must never return a bare suffix such as com.tr.
        if registered == ext.suffix.lower():
            return None, 'invalid_public_suffix'
        return registered, 'bundled_public_suffix_list'
    return None, 'unknown_public_suffix'


def check_psl() -> None:
    """Fail before a long batch if the optional dependency isn't installed/valid."""
    cases = {
        'pixad.com.tr': 'pixad.com.tr',
        'www.pixad.com.tr': 'pixad.com.tr',
        'portal.khanhhoa.gov.vn': 'khanhhoa.gov.vn',
        'school.haiphong.edu.vn': 'haiphong.edu.vn',
        'www.conferencewire.co.uk': 'conferencewire.co.uk',
        'example.com': 'example.com',
    }
    for host, expected in cases.items():
        actual, method = registration_domain(host)
        if actual != expected or method != 'bundled_public_suffix_list':
            raise RuntimeError(
                f'PSL_SELF_CHECK_FAILED: {host} -> {actual!r} ({method}), '
                f'expected {expected!r}. Update/install tldextract.'
            )


def _ripe_json(endpoint: str, params: dict[str, str], timeout: float) -> dict[str, Any]:
    """HTTPS only, fixed provider/endpoint, bounded response, no redirects."""
    if endpoint not in {'network-info', 'as-overview'}:
        raise ValueError('Unsupported RIPEstat endpoint')
    url = RIPESTAT_BASE + endpoint + '/data.json'
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        with client.stream('GET', url, params=params, headers={'Accept': 'application/json'}) as resp:
            if resp.status_code == 429:
                raise RuntimeError('ASN_PROVIDER_RATE_LIMITED')
            if resp.status_code != 200:
                raise RuntimeError(f'ASN_PROVIDER_HTTP_{resp.status_code}')
            data = bytearray()
            for chunk in resp.iter_bytes(chunk_size=8192):
                if len(data) + len(chunk) > MAX_PROVIDER_BYTES:
                    raise RuntimeError('ASN_PROVIDER_TOO_LARGE')
                data.extend(chunk)
    doc = json.loads(data)
    if not isinstance(doc, dict) or not isinstance(doc.get('data'), dict):
        raise RuntimeError('ASN_PROVIDER_INVALID_JSON')
    return doc['data']


def query_asn_https(ip: str, timeout: float = 3.0) -> dict[str, Any]:
    result = {'asn': None, 'as_org': None, 'country': None, 'status': 'skipped',
              'error': None, 'provider': 'RIPEstat HTTPS', 'query_ip': ip}
    if not public_ip(ip):
        result['error'] = 'NO_GLOBAL_PUBLIC_IP'
        return result
    try:
        data = _ripe_json('network-info', {'resource': ip}, timeout)
        asns = data.get('asns')
        if not isinstance(asns, list) or not asns:
            result.update(status='unavailable', error='ASN_NOT_AVAILABLE')
            return result
        asn = int(asns[0])
        if asn <= 0:
            result.update(status='unavailable', error='INVALID_ASN')
            return result
        result['asn'] = asn
        result['prefix'] = data.get('prefix')
        try:
            overview = _ripe_json('as-overview', {'resource': f'AS{asn}'}, timeout)
            result['as_org'] = overview.get('holder') or None
        except Exception as err:
            result['org_lookup_error'] = type(err).__name__
        # RIPEstat network-info does not supply country. Leave unknown, don't infer.
        result['status'] = 'success'
    except httpx.TimeoutException:
        result.update(status='timeout', error='ASN_PROVIDER_TIMEOUT')
    except Exception as exc:
        code = str(exc)
        if code == 'ASN_PROVIDER_RATE_LIMITED':
            result.update(status='rate_limited', error=code)
        else:
            result.update(status='error', error=code[:140] if code.startswith('ASN_') else f'ASN_{type(exc).__name__}')
    return result


def _issuer_from_cert(cert: dict[str, Any]) -> str | None:
    common = None
    for rdn in cert.get('issuer', ()):
        for key, val in rdn:
            if key == 'organizationName':
                return str(val)
            if key == 'commonName':
                common = str(val)
    return common


def _unverified_cert_evidence(host: str, ip: str, timeout: float, port: int) -> dict[str, Any]:
    """Extract DER fields from an invalid certificate without calling it trusted.

    The second handshake is pinned to the SAME already-vetted public IP. It is
    used only after verified TLS fails. No certificate fields from this path
    can be used as *verified* TLS/CA model features.
    """
    evidence: dict[str, Any] = {}
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # evidence ONLY; status remains invalid_cert
        with socket.create_connection((ip, port), timeout=timeout) as conn:
            with context.wrap_socket(conn, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        if not der or len(der) > 131_072:
            return {'unverified_evidence_error': 'NO_OR_OVERSIZE_DER'}
        cert = x509.load_der_x509_certificate(der)
        issuer = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        if not issuer:
            issuer = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        evidence['observed_issuer_unverified'] = str(issuer[0].value) if issuer else None
        validity = cert.not_valid_before_utc
        evidence['observed_not_before_unverified'] = validity.isoformat()
        evidence['observed_cert_age_days_unverified'] = max(
            (datetime.now(timezone.utc) - validity).days, 0)
        evidence['certificate_observed_unverified'] = True
    except Exception as exc:
        evidence['unverified_evidence_error'] = type(exc).__name__
    return evidence


def query_tls_pinned(host: str, ip: str, timeout: float = 3.0, port: int = 443) -> dict[str, Any]:
    """Verified TLS connection to a vetted public IP; SNI/cert checks use host."""
    out = {'issuer': None, 'not_before': None, 'cert_age_days': None,
           'status': 'skipped', 'error': None, 'connect_ip': ip, 'tls_port': port}
    valid, reason = validate_domain_name(host)
    if not valid or not public_ip(ip) or port != 443:
        out['error'] = reason if not valid else 'UNSAFE_TLS_TARGET'
        return out
    try:
        ctx = ssl.create_default_context()
        # Use an already DNS-resolved public IP, never resolve host again here.
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        if not cert:
            out.update(status='no_cert', error='TLS_NO_CERT')
            return out
        out['issuer'] = _issuer_from_cert(cert)
        nb = cert.get('notBefore')
        if nb:
            dt = datetime.fromtimestamp(ssl.cert_time_to_seconds(nb), timezone.utc)
            out['not_before'] = dt.isoformat()
            out['cert_age_days'] = max((datetime.now(timezone.utc) - dt).days, 0)
        out['status'] = 'success'
        out['verified'] = True
    except (TimeoutError, socket.timeout):
        out.update(status='timeout', error='TLS_TIMEOUT')
    except ssl.SSLCertVerificationError as exc:
        out.update(status='invalid_cert', error='TLS_CERT_VERIFICATION_FAILED',
                   verified=False,
                   verification_reason=str(getattr(exc, 'verify_message', '') or 'VERIFY_FAILED')[:140])
        out.update(_unverified_cert_evidence(host, ip, timeout, port))
    except Exception as exc:
        out.update(status='error', error=f'TLS_{type(exc).__name__}')
    return out


def cached_provider_lookup(cache: dict | None, category: str, key: str,
                           query, *, lifetime: float = 3600.0) -> tuple[dict, str, str]:
    """Short-lived per-process cache for same registered domain / IPv4.

    Transient failures are never cached; the source timestamp is carried
    forward when a different hostname reuses an existing provider response.
    """
    bucket = cache.setdefault(category, {}) if cache is not None else None
    now = time.monotonic()
    if bucket is not None and key in bucket:
        monotonic_at, collected_at, value = bucket[key]
        if now - monotonic_at < lifetime:
            return copy.deepcopy(value), collected_at, 'batch_cache'
    result = query()
    collected_at = timestamp()
    if bucket is not None and result.get('status') in ('success', 'not_found'):
        bucket[key] = (now, collected_at, copy.deepcopy(result))
    return result, collected_at, 'live'


def collect_one(host: str, *, timeout: float = 3.0, asn: bool = True,
                tls: bool = False, lookup_cache: dict | None = None) -> dict[str, Any]:
    checked, reason = validate_domain_name(host)
    if not checked:
        raise ValueError(f'Invalid/unsafe host {host!r}: {reason}')
    ts = timestamp()
    rd, method = registration_domain(host)
    dns = query_dns(host, timeout=timeout)
    dns_at = timestamp()
    rdap_at = None
    rdap_source = 'not_collected'
    if rd:
        registration, rdap_at, rdap_source = cached_provider_lookup(
            lookup_cache, 'rdap', rd, lambda: query_rdap(rd, timeout=timeout))
        registration['queried_registration_domain'] = rd
        registration['registration_domain_method'] = method
        if registration.get('status') == 'not_found':
            registration['interpretation'] = '404_NOT_PROOF_OF_UNREGISTERED_DOMAIN_OR_NO_RDAP_SUPPORT'
    else:
        registration = {'status': 'skipped', 'error': 'NO_REGISTRABLE_DOMAIN',
                        'queried_registration_domain': None,
                        'registration_domain_method': method}
    ips = ([str(x) for x in dns.get('a', []) if public_ip(str(x))]
           or [str(x) for x in dns.get('aaaa', []) if public_ip(str(x))])
    asn_at = None
    asn_source = 'not_collected'
    if asn and ips:
        net, asn_at, asn_source = cached_provider_lookup(
            lookup_cache, 'asn', ips[0],
            lambda: query_asn_https(ips[0], timeout=timeout))
    else:
        net = {'status': 'skipped', 'error': 'ASN_DISABLED' if not asn else 'NO_GLOBAL_PUBLIC_IP',
               'provider': 'RIPEstat HTTPS'}
    if tls and ips:
        cert = query_tls_pinned(host, ips[0], timeout=timeout)
        tls_at = timestamp()
    else:
        cert = {'status': 'skipped', 'error': 'TLS_DISABLED' if not tls else 'NO_GLOBAL_PUBLIC_IP'}
        tls_at = None
    return {
        'domain': host, 'snapshot_id': f'{host}|{ts}', 'queried_at': ts,
        'source': 'live', 'collector_version': EXTRACTOR_VERSION,
        'is_safe_target': True, 'scope': 'current_metadata_not_historical',
        'registration_domain': rd, 'registration_domain_method': method,
        'dns': dns, 'rdap': registration, 'network': net, 'tls': cert,
        'component_collected_at': {'dns': dns_at, 'rdap': rdap_at,
                                   'network': asn_at, 'tls': tls_at},
        'component_source': {'dns': 'live', 'rdap': rdap_source,
                             'network': asn_source, 'tls': 'live' if tls_at else 'disabled_or_unavailable'},
    }
