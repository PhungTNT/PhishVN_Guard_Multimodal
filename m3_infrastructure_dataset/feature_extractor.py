#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PhishVN Guard M3 -> Bao handover builder (offline, auditable).

This utility DOES NOT fetch or render user-supplied URLs. It reads URL records,
optionally joins trustworthy *previously collected* M3 snapshots, and exports
Bao's 30 numeric columns plus row-level provenance.

Default lexical extraction is a clearly labeled compatibility PREVIEW because
Bao's original models.detector helper/constants are absent in Linh's handover.
When Bao's complete code is available, run --mode bao from his project root;
that mode calls models.feature_extractor.URLFeatureExtractor verbatim.
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import importlib
import ipaddress
import json
import math
import re
import sys
import unicodedata
from urllib.parse import unquote
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

EXTRACTOR_VERSION = "linh-m3-bao-handover-1.1.0-asof-live"
FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length", "num_dots",
    "num_hyphens", "num_underscores", "num_slashes", "num_digits_host",
    "num_subdomains", "has_ip_host", "is_suspicious_tld", "shannon_entropy",
    "has_homoglyph", "has_brand_in_subdomain", "has_brand_in_path",
    "num_sensitive_words", "has_infra", "domain_age_days",
    "is_domain_under_7d", "is_domain_under_30d", "is_domain_under_90d",
    "dns_ttl", "is_low_ttl", "missing_ns", "cert_age_days",
    "is_new_cert", "is_cheap_registrar", "is_risky_asn", "is_free_ssl",
]
SENSITIVE_WORDS = frozenset({
    "login", "signin", "verify", "verification", "account", "secure",
    "security", "banking", "ebank", "otp", "xacthuc", "capnhat",
    "vneid", "dichvucong", "dvc", "sinh-trac-hoc", "sinhtrachoc",
    "hoanthue", "phatnguoi", "xacminh", "khoataikhoan", "khuyenmai",
    "quatang", "nhanthuong", "tri-an", "cskh", "hotro",
})
CHEAP_REGISTRARS = (
    "namecheap", "godaddy", "namesilo", "name.com", "dynadot", "epik",
    "porkbun", "spaceship", "hostinger", "tucows",
)
RISKY_AS_ORGS = (
    "cloudflare", "fastly", "ovh", "hetzner", "digitalocean", "linode",
    "vultr", "choopa", "m247", "hostinger", "contabo",
)
FREE_SSL_ISSUERS = (
    "let's encrypt", "letsencrypt", "cpanel", "zerossl", "cloud flare",
    "cloudflare", "r3", "e1", "sectigo free",
)
# Provisional only. For exact behavior use --mode bao (models.detector required).
PREVIEW_SUSPICIOUS_TLDS = frozenset({
    ".xyz", ".top", ".click", ".shop", ".online", ".site", ".icu",
    ".vip", ".buzz", ".live",
})
# Approximation only; for model split grouping do NOT use this subset PSL.
PREVIEW_TWO_LEVEL_SUFFIX = frozenset({
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "ac.vn", "biz.vn",
    "info.vn", "name.vn", "pro.vn", "health.vn", "int.vn", "co.uk",
    "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "com.br", "com.cn", "com.sg", "com.my",
})
ID_FIELDS = [
    "sample_id", "url", "domain", "label", "split", "observed_at",
    "collected_at", "source_dataset", "source_tier", "label_source",
    "channel", "url_validation_status", "infrastructure_source",
    "lexical_extractor_mode",
]
RAW_FIELDS = [
    "registrar", "asn", "as_org", "country", "ca_name", "dns_a_count",
    "dns_ns_count", "dns_mx_count", "dns_status", "rdap_status",
    "asn_status", "ca_status",
]
# Snapshot columns are AUDIT/PROVENANCE, not predictors. Only FEATURE_NAMES is the
# numeric 30-feature input for Bao's LightGBM. Keep all real query outcomes,
# including NXDOMAIN / invalid TLS, even when has_infra is 0.
SNAPSHOT_COLUMNS = [
    "snapshot_recorded", "snapshot_id", "snapshot_queried_at",
    "snapshot_time_relation", "snapshot_usable_for_history", "snapshot_collector_version",
    "snapshot_source", "snapshot_scope", "snapshot_registration_domain",
    "snapshot_registration_domain_method", "snapshot_dns_status", "snapshot_dns_error",
    "snapshot_dns_a_ips", "snapshot_dns_aaaa_ips", "snapshot_dns_ns_hosts",
    "snapshot_dns_mx_hosts", "snapshot_dns_ttl_observed",
    "snapshot_dns_record_status_json", "snapshot_dns_record_errors_json",
    "snapshot_rdap_status", "snapshot_rdap_error", "snapshot_rdap_domain",
    "snapshot_rdap_registrar", "snapshot_rdap_created_at", "snapshot_rdap_expires_at",
    "snapshot_rdap_updated_at", "snapshot_rdap_age_days",
    "snapshot_rdap_nameservers", "snapshot_rdap_domain_status",
    "snapshot_asn_status", "snapshot_asn_error", "snapshot_asn_number",
    "snapshot_as_org", "snapshot_asn_country", "snapshot_asn_provider",
    "snapshot_query_ip", "snapshot_ip_prefix",
    "snapshot_country_source", "snapshot_country_status", "snapshot_country_error",
    "snapshot_country_ip", "snapshot_country_collected_at",
    "snapshot_tls_status", "snapshot_tls_error", "snapshot_tls_verified",
    "snapshot_tls_issuer_verified", "snapshot_tls_not_before_verified",
    "snapshot_tls_cert_age_days_verified", "snapshot_tls_verification_reason",
    "snapshot_tls_connect_ip", "snapshot_tls_port",
    "snapshot_tls_observed_issuer_unverified",
    "snapshot_tls_observed_not_before_unverified",
    "snapshot_tls_observed_cert_age_days_unverified",
    "snapshot_tls_certificate_observed_unverified",
    "snapshot_dns_collected_at", "snapshot_rdap_collected_at",
    "snapshot_asn_collected_at", "snapshot_tls_collected_at",
    "snapshot_dns_collection_source", "snapshot_rdap_collection_source",
    "snapshot_asn_collection_source", "snapshot_tls_collection_source",
    "snapshot_whois_supplementary_status", "snapshot_whois_supplementary_registrar",
    "snapshot_whois_supplementary_creation_date", "snapshot_whois_supplementary_age_days",
    "snapshot_whois_supplementary_source", "snapshot_whois_supplementary_queried_at",
    "snapshot_raw_json",
]
assert len(SNAPSHOT_COLUMNS) == len(set(SNAPSHOT_COLUMNS))
DATA_COLUMNS = ID_FIELDS + FEATURE_NAMES + RAW_FIELDS + SNAPSHOT_COLUMNS


def flatten_snapshot(snap: dict | None, meta: dict) -> dict:
    """Flatten the *actual selected* JSONL record into one CSV row.

    The raw serialized snapshot is retained verbatim as data inside the last
    column, allowing Bao to read any future JSON fields not listed here.
    This is NOT an imputation routine; failed services stay failed.
    """
    empty = {name: "" for name in SNAPSHOT_COLUMNS}
    empty["snapshot_recorded"] = 0
    if snap is None:
        return empty
    raw = snap.get("infrastructure", snap)
    if not isinstance(raw, dict):
        raise ValueError("Invalid snapshot infrastructure section")
    dns = raw.get("dns") or {}
    rdap = raw.get("rdap") or raw.get("whois") or {}
    net = raw.get("network") or {}
    tls = raw.get("tls") or {}
    supplement = raw.get("whois_supplementary") or {}
    if not isinstance(supplement, dict):
        raise ValueError("Invalid whois_supplementary section")
    if not all(isinstance(section, dict) for section in (dns, rdap, net, tls)):
        raise ValueError("Invalid snapshot DNS/RDAP/ASN/TLS section")
    parts = raw.get("component_collected_at") or {}
    sources = raw.get("component_source") or {}
    if not isinstance(parts, dict) or not isinstance(sources, dict):
        raise ValueError("Invalid component provenance section")

    def items(value):
        if isinstance(value, list):
            return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        return "" if value is None else str(value)

    def as_json(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")) if isinstance(value, (dict, list)) else ""

    def scalar(value):
        if isinstance(value, bool):
            return str(value).lower()
        return "" if value is None else value

    out = {
        "snapshot_recorded": 1,
        "snapshot_id": meta.get("snapshot_id") or snap.get("snapshot_id") or "",
        "snapshot_queried_at": meta.get("snapshot_queried_at") or snap.get("queried_at") or "",
        "snapshot_time_relation": meta.get("snapshot_time_relation") or "",
        "snapshot_usable_for_history": meta.get("snapshot_usable_for_history") or "no",
        "snapshot_collector_version": snap.get("collector_version") or "",
        "snapshot_source": snap.get("source") or raw.get("source") or "",
        "snapshot_scope": snap.get("scope") or "",
        "snapshot_registration_domain": raw.get("registration_domain") or "",
        "snapshot_registration_domain_method": raw.get("registration_domain_method") or "",
        "snapshot_dns_status": dns.get("status") or "not_collected",
        "snapshot_dns_error": dns.get("error") or "",
        "snapshot_dns_a_ips": items(dns.get("a")),
        "snapshot_dns_aaaa_ips": items(dns.get("aaaa")),
        "snapshot_dns_ns_hosts": items(dns.get("ns")),
        "snapshot_dns_mx_hosts": items(dns.get("mx")),
        "snapshot_dns_ttl_observed": scalar(dns.get("ttl")),
        "snapshot_dns_record_status_json": as_json(dns.get("record_status")),
        "snapshot_dns_record_errors_json": as_json(dns.get("record_errors")),
        "snapshot_rdap_status": rdap.get("status") or "not_collected",
        "snapshot_rdap_error": rdap.get("error") or "",
        "snapshot_rdap_domain": rdap.get("domain") or "",
        "snapshot_rdap_registrar": rdap.get("registrar") or "",
        "snapshot_rdap_created_at": rdap.get("created_at") or "",
        "snapshot_rdap_expires_at": rdap.get("expires_at") or "",
        "snapshot_rdap_updated_at": rdap.get("updated_at") or "",
        "snapshot_rdap_age_days": scalar(rdap.get("domain_age_days")),
        "snapshot_rdap_nameservers": items(rdap.get("nameservers")),
        "snapshot_rdap_domain_status": items(rdap.get("domain_status")),
        "snapshot_asn_status": net.get("status") or "not_collected",
        "snapshot_asn_error": net.get("error") or "",
        "snapshot_asn_number": scalar(net.get("asn")),
        "snapshot_as_org": net.get("as_org") or "",
        "snapshot_asn_country": net.get("country") or "",
        "snapshot_asn_provider": net.get("provider") or "",
        "snapshot_query_ip": net.get("query_ip") or "",
        "snapshot_ip_prefix": net.get("prefix") or "",
        "snapshot_country_source": net.get("country_source") or "",
        "snapshot_country_status": net.get("country_status") or "",
        "snapshot_country_error": net.get("country_error") or "",
        "snapshot_country_ip": net.get("country_ip") or "",
        "snapshot_country_collected_at": net.get("country_collected_at") or "",
        "snapshot_tls_status": tls.get("status") or "not_collected",
        "snapshot_tls_error": tls.get("error") or "",
        "snapshot_tls_verified": scalar(tls.get("verified")),
        "snapshot_tls_issuer_verified": (tls.get("issuer") or "") if tls.get("verified") is True else "",
        "snapshot_tls_not_before_verified": (tls.get("not_before") or "") if tls.get("verified") is True else "",
        "snapshot_tls_cert_age_days_verified": scalar(tls.get("cert_age_days")) if tls.get("verified") is True else "",
        "snapshot_tls_verification_reason": tls.get("verification_reason") or "",
        "snapshot_tls_connect_ip": tls.get("connect_ip") or "",
        "snapshot_tls_port": scalar(tls.get("tls_port")),
        "snapshot_tls_observed_issuer_unverified": tls.get("observed_issuer_unverified") or "",
        "snapshot_tls_observed_not_before_unverified": tls.get("observed_not_before_unverified") or "",
        "snapshot_tls_observed_cert_age_days_unverified": scalar(tls.get("observed_cert_age_days_unverified")),
        "snapshot_tls_certificate_observed_unverified": scalar(tls.get("certificate_observed_unverified")),
        "snapshot_dns_collected_at": parts.get("dns") or "",
        "snapshot_rdap_collected_at": parts.get("rdap") or "",
        "snapshot_asn_collected_at": parts.get("network") or "",
        "snapshot_tls_collected_at": parts.get("tls") or "",
        "snapshot_dns_collection_source": sources.get("dns") or "",
        "snapshot_rdap_collection_source": sources.get("rdap") or "",
        "snapshot_asn_collection_source": sources.get("network") or "",
        "snapshot_tls_collection_source": sources.get("tls") or "",
        "snapshot_whois_supplementary_status": supplement.get("status") or ("success" if supplement.get("is_available") else "not_collected"),
        "snapshot_whois_supplementary_registrar": supplement.get("registrar") or "",
        "snapshot_whois_supplementary_creation_date": supplement.get("creation_date") or "",
        "snapshot_whois_supplementary_age_days": scalar(supplement.get("domain_age_days")),
        "snapshot_whois_supplementary_source": supplement.get("source") or "",
        "snapshot_whois_supplementary_queried_at": supplement.get("queried_at") or "",
        "snapshot_raw_json": json.dumps(snap, ensure_ascii=False, separators=(",", ":")),
    }
    assert set(out) == set(SNAPSHOT_COLUMNS)
    return out


META_COLUMNS = [
    "sample_id", "domain", "observed_at", "collected_at", "source_dataset",
    "dataset_sha256", "url_validation_status", "attempted_dns",
    "attempted_rdap", "attempted_asn", "attempted_ca", "dns_source",
    "rdap_source", "asn_source", "ca_source", "dns_status", "rdap_status",
    "asn_status", "ca_status", "dns_error", "rdap_error", "asn_error",
    "ca_error", "enrichment_source", "snapshot_queried_at", "snapshot_id",
    "snapshot_time_relation", "snapshot_usable_for_history",
    "missing_infra_fields", "missing_infra_count", "extractor_version",
    "dataset_observation_field", "notes",
    "dns_collected_at", "rdap_collected_at", "asn_collected_at", "tls_collected_at",
    "dns_collection_source", "rdap_collection_source", "asn_collection_source", "tls_collection_source",
]


def sha256(path: Path) -> str:
    d = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            d.update(chunk)
    return d.hexdigest()


def time_parse(text: str | None) -> datetime | None:
    if not text:
        return None
    value = text.strip()
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def validate_url(url: str) -> tuple[str, str]:
    try:
        p = urlsplit(url)
        host = (p.hostname or "").lower().rstrip(".")
        if p.scheme.lower() not in ("http", "https"):
            return host, "invalid_scheme"
        if not host:
            return host, "missing_hostname"
        if p.username is not None or p.password is not None:
            return host, "userinfo_present_review_required"
        if p.port is not None and not 0 < p.port < 65536:
            return host, "invalid_port"
        return host, "valid"
    except (ValueError, TypeError):
        return "", "invalid_parse"


# Use the bundled Public Suffix List so co.th, com.pg, gov.vn, etc. parse correctly.
_M3_BRAND_PSL_EXTRACTOR = None

def registered_domain_preview(host: str) -> str:
    global _M3_BRAND_PSL_EXTRACTOR
    import tldextract
    host = (host or "").lower().rstrip(".")
    if _M3_BRAND_PSL_EXTRACTOR is None:
        # Bundled PSL: deterministic, does not fetch the list over the network.
        _M3_BRAND_PSL_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
    parsed = _M3_BRAND_PSL_EXTRACTOR(host)
    if parsed.domain and parsed.suffix:
        return parsed.domain + "." + parsed.suffix
    return host


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = collections.Counter(text)
    return round(-sum((n / len(text)) * math.log2(n / len(text)) for n in freq.values()), 4)


def _num(value: object) -> float | None:
    if isinstance(value, bool) or value is None or value == "":
        return None
    try:
        f = float(value)
        return f if math.isfinite(f) else None
    except (TypeError, ValueError):
        return None


def _status(section: dict | None, absent="not_collected") -> str:
    if section is None:
        return absent
    val = section.get("status")
    if val:
        return str(val)
    return "present_without_status" if section else absent


def _is_good_status(status: str) -> bool:
    return status in {"success", "ok", "present_without_status"}


def load_snapshots(path: Path | None) -> dict[str, dict]:
    """Load append-only snapshot history and select latest query per key.

    Repeated domain keys are legitimate when the collector retries a failed
    query or upgrades TLS. Always use the latest UTC timestamp, never CSV
    order; equal timestamp with conflicting content fails closed. The full
    JSONL is retained in the Bao handover as provenance evidence.
    """
    if path is None:
        return {}
    snapshots: dict[str, dict] = {}
    with path.open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on snapshot line {number}: {exc}") from exc
            if not isinstance(data, dict):
                raise ValueError(f"Invalid snapshot JSON object on line {number}")
            key = str(data.get("sample_id") or data.get("domain") or "").strip().lower()
            if not key:
                raise ValueError(f"Snapshot line {number} has neither sample_id nor domain")
            current = snapshots.get(key)
            if current is None:
                snapshots[key] = data
                continue
            old_time = time_parse(str(current.get("queried_at") or ""))
            new_time = time_parse(str(data.get("queried_at") or ""))
            if old_time is None or new_time is None:
                raise ValueError(f"Repeated snapshot key {key!r} has invalid timestamp at line {number}")
            if old_time == new_time and current != data:
                raise ValueError(f"Conflicting snapshots for {key!r} at same timestamp on line {number}")
            if new_time > old_time:
                snapshots[key] = data
    return snapshots


def load_snapshot_history(path: Path | None) -> dict[str, list[dict]]:
    """Keep all immutable versions, not just last, so historical as-of join is possible."""
    history: dict[str, list[dict]] = collections.defaultdict(list)
    if path is None:
        return history
    with path.open(encoding="utf-8-sig") as f:
        for line_number, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSONL line {line_number}: {exc}") from exc
            if not isinstance(item, dict):
                raise ValueError(f"JSONL line {line_number} is not an object")
            key = str(item.get("sample_id") or item.get("domain") or "").strip().lower().rstrip(".")
            if not key:
                raise ValueError(f"JSONL line {line_number} missing sample_id/domain")
            if time_parse(str(item.get("queried_at") or "")) is None:
                raise ValueError(f"JSONL line {line_number} missing valid queried_at")
            history[key].append(item)
    for records in history.values():
        records.sort(key=lambda r: time_parse(str(r["queried_at"])))
    return history


def latest_eligible_snapshot(records: list[dict], observed_at: str,
                             allow_future_snapshots: bool) -> dict | None:
    """Pick latest current or latest FULLY pre-observation snapshot.

    A later upgrade may have post-observation TLS while queried_at stays old:
    use maximum component time, not a potentially stale queried_at.
    """
    if not records:
        return None
    if allow_future_snapshots:
        return records[-1]
    obs = time_parse(observed_at)
    if obs is None:
        return records[-1]  # normalize_snapshot will reject unknown observation time
    eligible = []
    for record in records:
        qt = time_parse(str(record.get("queried_at") or ""))
        parts = record.get("component_collected_at") or {}
        if not isinstance(parts, dict):
            continue
        stamps = [qt]
        for value in parts.values():
            if value:
                dt = time_parse(str(value))
                if dt is None:
                    stamps = []
                    break
                stamps.append(dt)
        if stamps and max(stamps) <= obs:
            eligible.append(record)
    return eligible[-1] if eligible else records[-1]


def normalize_snapshot(snap: dict | None, observed_at: str, expected_host: str,
                       allow_future_snapshots: bool) -> tuple[dict | None, dict]:
    """Return Bao infrastructure contract + provenance. Do not backdate snapshots."""
    missing = ["domain_age_days", "dns_ttl", "dns_ns", "cert_age_days", "registrar", "asn", "as_org", "ca_name"]
    empty = {
        "dns_status": "not_collected", "rdap_status": "not_collected",
        "asn_status": "not_collected", "ca_status": "not_collected",
        "dns_error": "", "rdap_error": "", "asn_error": "", "ca_error": "",
        "dns_source": "", "rdap_source": "", "asn_source": "", "ca_source": "",
        "enrichment_source": "unavailable", "snapshot_queried_at": "",
        "snapshot_id": "", "snapshot_time_relation": "not_available",
        "snapshot_usable_for_history": "no", "missing_infra_fields": ";".join(missing),
        "missing_infra_count": len(missing), "attempted_dns": "no",
        "attempted_rdap": "no", "attempted_asn": "no", "attempted_ca": "no",
        "notes": "No DNS/RDAP/ASN/CA snapshot was supplied; no network queries performed",
        **{key: "" for key in ("dns_collected_at", "rdap_collected_at", "asn_collected_at", "tls_collected_at",
                                 "dns_collection_source", "rdap_collection_source", "asn_collection_source", "tls_collection_source")},
    }
    if snap is None:
        return None, empty
    raw = snap.get("infrastructure", snap)
    if not isinstance(raw, dict):
        raise ValueError("Snapshot 'infrastructure' must be an object")
    snap_domain = str(raw.get("domain") or snap.get("domain") or "").strip().lower().rstrip(".")
    queried_at = str(snap.get("queried_at") or raw.get("queried_at") or "")
    source = str(snap.get("source") or raw.get("source") or ("cache" if raw.get("cached") else "live"))
    if source not in ("cache", "live", "unavailable"):
        source = "unavailable"
    snap_id = str(snap.get("snapshot_id") or snap.get("sample_id") or snap_domain)
    if snap_domain and snap_domain != expected_host:
        raise ValueError(f"Snapshot domain mismatch: {snap_domain} != {expected_host}")
    if raw.get("is_safe_target") is False:
        empty.update(snapshot_queried_at=queried_at, snapshot_id=snap_id,
                     snapshot_time_relation="blocked_target",
                     notes="Excluded: M3 reported unsafe/blocked domain target")
        return None, empty
    query_time = time_parse(queried_at)
    obs_time = time_parse(observed_at)
    parts = raw.get("component_collected_at") or {}
    if not isinstance(parts, dict):
        raise ValueError("component_collected_at must be an object")
    component_times = []
    invalid_component_time = False
    for component in ("dns", "rdap", "network", "tls"):
        val = parts.get(component)
        if val:
            parsed = time_parse(str(val))
            if parsed is None:
                invalid_component_time = True
            else:
                component_times.append(parsed)
    # A snapshot can be augmented later (TLS, RDAP fixes). Use the newest
    # component timestamp for the historical cutoff, not merely the initial
    # snapshot `queried_at`, which may precede the actual RDAP/TLS collection.
    effective_time = max([query_time, *component_times]) if query_time else None
    relation = "unknown_time"
    if invalid_component_time:
        relation = "invalid_component_time"
    elif effective_time and obs_time:
        relation = "after_observation" if effective_time > obs_time else "at_or_before_observation"
    elif effective_time:
        relation = "observation_unknown"
    component_sources = raw.get("component_source") or {}
    if not isinstance(component_sources, dict):
        raise ValueError("component_source must be an object")
    empty.update({
        "dns_collected_at": str(parts.get("dns") or ""),
        "rdap_collected_at": str(parts.get("rdap") or ""),
        "asn_collected_at": str(parts.get("network") or ""),
        "tls_collected_at": str(parts.get("tls") or ""),
        "dns_collection_source": str(component_sources.get("dns") or source),
        "rdap_collection_source": str(component_sources.get("rdap") or source),
        "asn_collection_source": str(component_sources.get("network") or source),
        "tls_collection_source": str(component_sources.get("tls") or source),
    })
    # Historical must fail closed on unknown observation time or malformed
    # component dates; only current-inference preview allows post-observation.
    accepted = bool(query_time and not invalid_component_time and
                    (allow_future_snapshots or relation == "at_or_before_observation"))
    if not accepted:
        empty.update(
            enrichment_source="unavailable", snapshot_queried_at=queried_at,
            snapshot_id=snap_id, snapshot_time_relation=relation,
            notes=("Snapshot excluded: invalid component timestamp" if invalid_component_time else
                   "Snapshot not used: missing query time or newer than observation; --allow-future-snapshots is preview only"),
        )
        return None, empty
    dns = raw.get("dns") or {}
    rdap = raw.get("rdap") or raw.get("whois") or {}
    supp = raw.get("whois_supplementary") or {}
    net = raw.get("network") or {}
    tls = raw.get("tls") or {}
    if not all(isinstance(x, dict) for x in (dns, rdap, supp, net, tls)):
        raise ValueError("Snapshot sections DNS/RDAP/ASN/TLS must be dictionaries")
    dns_status = _status(dns)
    rdap_status = _status(rdap)
    asn_status = _status(net)
    ca_status = _status(tls)
    # A missing/failed service never counts as evidence that a feature is false.
    if not (_is_good_status(dns_status) or dns_status == "partial"):
        dns = {}
    if not _is_good_status(rdap_status):
        rdap = {}
    if not _is_good_status(asn_status):
        # GeoIP is independently verified via a public IP; keep country even if
        # the ASN provider is unavailable. Do not fabricate an ASN.
        c = net.get("country")
        net = {"country": c} if isinstance(c, str) and len(c) == 2 else {}
    if not _is_good_status(ca_status):
        tls = {}
    age = _num(rdap.get("domain_age_days"))
    if age is None:
        age = _num(supp.get("domain_age_days"))
    registrar = rdap.get("registrar") or supp.get("registrar")
    ttl = _num(dns.get("ttl"))
    ca_age = _num(tls.get("cert_age_days"))
    # Retain successful partial DNS evidence without interpreting timed-out
    # NS lookups as an empty / missing delegation.
    record_status = dns.get("record_status") or {}
    ns = dns.get("ns") if isinstance(dns.get("ns"), list) else None
    if record_status and record_status.get("NS") not in ("success", "no_answer"):
        ns = None
    a = dns.get("a") if isinstance(dns.get("a"), list) else None
    aaaa = dns.get("aaaa") if isinstance(dns.get("aaaa"), list) else None
    if record_status and record_status.get("A") not in ("success", "no_answer"):
        a = None
    if record_status and record_status.get("AAAA") not in ("success", "no_answer"):
        aaaa = None
    missing_fields = [
        name for name, val in [
            ("domain_age_days", age), ("dns_ttl", ttl), ("dns_ns", ns),
            ("cert_age_days", ca_age), ("registrar", registrar),
            ("asn", net.get("asn")), ("as_org", net.get("as_org")),
            ("ca_name", tls.get("issuer")),
        ] if val is None or val == ""
    ]
    has_any = any(
        [age is not None, registrar, ttl is not None, ns is not None,
         ca_age is not None, net.get("asn") is not None, net.get("as_org"),
         tls.get("issuer"), net.get("country"), a is not None, aaaa is not None]
    )
    if not has_any or source == "unavailable":
        source = "unavailable"
    infra = None if source == "unavailable" else {
        "source": source,
        "whois": {"domain_age_days": age, "registrar": registrar},
        "dns": {"a": a, "aaaa": aaaa, "ns": ns, "ttl": ttl, "mx": dns.get("mx") if not record_status or record_status.get("MX") in ("success", "no_answer") else None},
        "network": {"asn": net.get("asn"), "as_org": net.get("as_org"), "country": net.get("country")},
        "tls": {"cert_age_days": ca_age, "issuer": tls.get("issuer")},
    }
    def attempt(section: dict | None, state: str) -> str:
        return "yes" if section or state not in ("not_collected", "not_attempted") else "no"
    out = {
        "dns_collected_at": str(parts.get("dns") or ""),
        "rdap_collected_at": str(parts.get("rdap") or ""),
        "asn_collected_at": str(parts.get("network") or ""),
        "tls_collected_at": str(parts.get("tls") or ""),
        "dns_collection_source": str(component_sources.get("dns") or source),
        "rdap_collection_source": str(component_sources.get("rdap") or source),
        "asn_collection_source": str(component_sources.get("network") or source),
        "tls_collection_source": str(component_sources.get("tls") or source),
        "attempted_dns": attempt(raw.get("dns"), dns_status),
        "attempted_rdap": attempt(raw.get("rdap") or raw.get("whois"), rdap_status),
        "attempted_asn": attempt(raw.get("network"), asn_status),
        "attempted_ca": attempt(raw.get("tls"), ca_status),
        "dns_status": dns_status, "rdap_status": rdap_status,
        "asn_status": asn_status, "ca_status": ca_status,
        "dns_error": str((raw.get("dns") or {}).get("error") or ""),
        "rdap_error": str((raw.get("rdap") or {}).get("error") or ""),
        "asn_error": str((raw.get("network") or {}).get("error") or ""),
        "ca_error": str((raw.get("tls") or {}).get("error") or ""),
        "dns_source": source if dns_status != "not_collected" else "",
        "rdap_source": source if rdap_status != "not_collected" else "",
        "asn_source": source if asn_status != "not_collected" else "",
        "ca_source": source if ca_status != "not_collected" else "",
        "enrichment_source": source, "snapshot_queried_at": queried_at,
        "snapshot_id": snap_id, "snapshot_time_relation": relation,
        "snapshot_usable_for_history": "yes" if relation == "at_or_before_observation" else "no",
        "missing_infra_fields": ";".join(missing_fields),
        "missing_infra_count": len(missing_fields),
        "notes": "Post-observation snapshot: not valid for historical E3" if relation != "at_or_before_observation" else "As-of snapshot; verify domain provenance",
    }
    return infra, out


def load_brand_keywords(path: Path | None) -> list[str]:
    """Read user-supplied Vietnamese brand KB without inventing brands.

    Supports arrays of strings, arrays of objects with brand/name/aliases, or
    object dictionaries with brands/targets/keywords. Missing KB is explicit.
    """
    if path is None:
        return []
    if not path.is_file():
        raise FileNotFoundError(f"Brand knowledge base not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    result: list[str] = []
    def visit(obj, mapping=False):
        if isinstance(obj, list):
            for v in obj:
                visit(v)
        elif isinstance(obj, dict):
            known = ("brand", "brand_name", "name", "keywords", "aliases", "alias", "brands", "targets")
            touched = False
            for field in known:
                if field in obj:
                    visit(obj[field], mapping=field in ("brands", "targets"))
                    touched = True
            if not touched and mapping:
                # Common brand-KB form: {"Vietcombank": ["vcb", "vietcombank"], ...}
                for key, value in obj.items():
                    visit(key)
                    visit(value)
        elif isinstance(obj, str):
            val = obj.strip()
            if val and 2 <= len(val) <= 100 and not any(c in val for c in ('/', ':', '\n')):
                result.append(val)
    visit(data, mapping=isinstance(data, dict) and not any(k in data for k in ("brands", "targets", "brand", "name", "keywords")))
    unique = list(dict.fromkeys(v.casefold() for v in result))
    if not unique:
        raise ValueError(f"Brand KB has no usable brand names: {path}")
    return unique


def _normalized_brand_text(text: str) -> str:
    decoded = unicodedata.normalize("NFKD", unquote(text).casefold())
    return "".join(c for c in decoded if not unicodedata.combining(c))


def _preview_brand_match(text: str, keywords: list[str]) -> float:
    """Exploratory signal ONLY: Bao's model may tokenize differently."""
    normalized = _normalized_brand_text(text)
    # Exclude extremely short ambiguous tokens; original values remain in Bao mode.
    return float(any(_normalized_brand_text(k) in normalized
                     for k in keywords if len(_normalized_brand_text(k)) >= 3))


def lexical_preview(url: str, infrastructure: dict | None, brand_keywords: list[str] | None = None) -> dict[str, float]:
    """Stand-alone PREVIEW; lexical constants and domain parsing not verified vs Bao."""
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    path = p.path or ""
    query = p.query or ""
    reg = registered_domain_preview(host)
    sub_part = host[:-len(reg)].rstrip(".") if reg and host.endswith(reg) else ""
    values: dict[str, float] = {name: 0.0 for name in FEATURE_NAMES}
    values.update({
        "url_length": float(len(url)), "host_length": float(len(host)),
        "path_length": float(len(path)), "query_length": float(len(query)),
        "num_dots": float(host.count(".")), "num_hyphens": float(host.count("-")),
        "num_underscores": float(host.count("_")),
        "num_slashes": float(path.count("/")),
        "num_digits_host": float(sum(c.isdigit() for c in host)),
        "num_subdomains": float(len([x for x in sub_part.split(".") if x])),
        "shannon_entropy": float(shannon_entropy(url)),
        "num_sensitive_words": float(sum(k in url.lower() for k in SENSITIVE_WORDS)),
        "is_suspicious_tld": float(any(host.endswith(tld) for tld in PREVIEW_SUSPICIOUS_TLDS)),
        "has_homoglyph": float(any(ord(c) > 127 for c in host)),
    })
    if brand_keywords:
        values["has_brand_in_subdomain"] = _preview_brand_match(sub_part, brand_keywords)
        values["has_brand_in_path"] = _preview_brand_match(path, brand_keywords)
    # Mirror Bao reference regex: lexical dotted-IPv4 shape check.
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        values["has_ip_host"] = 1.0
    return apply_infra(values, infrastructure)


def apply_infra(values: dict[str, float], infrastructure: dict | None) -> dict[str, float]:
    """Matches the supplied Bao reference's 13-infrastructure-feature policy."""
    if not infrastructure or infrastructure.get("source") == "unavailable":
        values["has_infra"] = 0.0
        for k in ("domain_age_days", "dns_ttl", "cert_age_days"):
            values[k] = -1.0
        return values
    values["has_infra"] = 1.0
    whois = infrastructure.get("whois") or {}
    age = _num(whois.get("domain_age_days"))
    values["domain_age_days"] = max(age, 0.0) if age is not None else -1.0
    if age is not None:
        values["is_domain_under_7d"] = float(age < 7)
        values["is_domain_under_30d"] = float(age < 30)
        values["is_domain_under_90d"] = float(age < 90)
    dns = infrastructure.get("dns") or {}
    ttl = _num(dns.get("ttl"))
    values["dns_ttl"] = ttl if ttl is not None else -1.0
    if ttl is not None:
        values["is_low_ttl"] = float(ttl < 300)
    if dns.get("ns") is not None and isinstance(dns.get("ns"), list) and not dns["ns"] and (dns.get("a") or dns.get("aaaa")):
        values["missing_ns"] = 1.0
    tls = infrastructure.get("tls") or {}
    cert = _num(tls.get("cert_age_days"))
    values["cert_age_days"] = max(cert, 0.0) if cert is not None else -1.0
    if cert is not None:
        values["is_new_cert"] = float(cert < 7)
    reg = str(whois.get("registrar") or "").lower()
    asorg = str((infrastructure.get("network") or {}).get("as_org") or "").lower()
    issuer = str(tls.get("issuer") or "").lower()
    values["is_cheap_registrar"] = float(any(x in reg for x in CHEAP_REGISTRARS))
    values["is_risky_asn"] = float(any(x in asorg for x in RISKY_AS_ORGS))
    values["is_free_ssl"] = float(any(x in issuer for x in FREE_SSL_ISSUERS))
    return values


def get_bao_extractor(brand_keywords: list[str] | None = None) -> object:
    try:
        module = importlib.import_module("models.feature_extractor")
    except ImportError as err:
        raise RuntimeError(
            "Bao mode requires his complete models.feature_extractor and models.detector; "
            "run from Bao's M4 project root or set PYTHONPATH. Original Linh zip lacks models.detector."
        ) from err
    if list(module.FEATURE_NAMES) != FEATURE_NAMES:
        raise ValueError("Bao's 30 feature columns differ: STOP and reconcile schema before training")
    if not brand_keywords:
        raise ValueError("Bao mode requires --brand-kb with real brand keywords; empty KB would silently zero both brand features")
    try:
        return module.URLFeatureExtractor(brand_keywords=set(brand_keywords))
    except TypeError as exc:
        raise RuntimeError("Bao URLFeatureExtractor does not support brand_keywords parameter; inspect M4 API") from exc


def _label_source(row: dict) -> tuple[str, str, str]:
    """Dataset-specific mapping; never synthesize labels or observation times."""
    return (
        str(row.get("id") or row.get("sample_id") or "").strip(),
        str(row.get("url_norm") or row.get("url") or "").strip(),
        str(row.get("scraped_at") or row.get("observed_at") or "").strip(),
    )


def generate(input_csv: Path, out_csv: Path, metadata_csv: Path,
             snapshots_path: Path | None = None, mode: str = "preview",
             allow_future_snapshots: bool = False,
             brand_keywords: list[str] | None = None) -> dict:
    source_sha = sha256(input_csv)
    snaps = load_snapshot_history(snapshots_path)
    bao = get_bao_extractor(brand_keywords) if mode == "bao" else None
    used = set()
    counts = collections.Counter()
    bad_urls: list[dict] = []
    missing_counts = collections.Counter()
    snapshot_hits = 0
    snapshot_recorded = 0
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    metadata_csv.parent.mkdir(parents=True, exist_ok=True)
    with input_csv.open(encoding="utf-8-sig", newline="") as stream, \
         out_csv.open("w", encoding="utf-8-sig", newline="") as feature_stream, \
         metadata_csv.open("w", encoding="utf-8-sig", newline="") as meta_stream:
        reader = csv.DictReader(stream)
        fields = set(reader.fieldnames or [])
        if not ("id" in fields or "sample_id" in fields) or "label" not in fields or "split" not in fields or not ("url_norm" in fields or "url" in fields):
            raise ValueError("Input requires id/sample_id, url/url_norm, label and split")
        writer = csv.DictWriter(feature_stream, fieldnames=DATA_COLUMNS, extrasaction="ignore")
        mwriter = csv.DictWriter(meta_stream, fieldnames=META_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        mwriter.writeheader()
        for lineno, row in enumerate(reader, 2):
            sid, url, observed_at = _label_source(row)
            if not sid or sid in used:
                raise ValueError(f"Missing or duplicate sample_id on CSV line {lineno}")
            used.add(sid)
            if not url:
                raise ValueError(f"Empty URL on CSV line {lineno}")
            if "://" not in url:  # only for source raw URL; do not resolve or crawl it
                url = "http://" + url
            host, validation = validate_url(url)
            source_host = str(row.get("domain") or "").strip().lower().rstrip(".")
            if host and source_host and host != source_host:
                validation = "dataset_domain_mismatch_review_required"
            if validation != "valid":
                bad_urls.append({"sample_id": sid, "url_validation_status": validation})
            # Do not enrich a malformed or mismatched URL with a *different*
            # host's network evidence. Keep its row and validation audit intact.
            records = (snaps.get(sid.lower()) or snaps.get(host) or []) if validation == 'valid' else []
            snap = latest_eligible_snapshot(records, observed_at, allow_future_snapshots)
            infra, meta = normalize_snapshot(snap, observed_at, host, allow_future_snapshots)
            # Post-observation data may appear in the CURRENT-TIME output only.
            # Never place future DNS/TLS/raw JSON into historical-safe features.
            export_snap = snap if snap is not None and (meta["snapshot_usable_for_history"] == "yes" or
                    (allow_future_snapshots and meta["snapshot_time_relation"] not in
                     ("blocked_target", "invalid_component_time", "unknown_time"))) else None
            snap_columns = flatten_snapshot(export_snap, meta)
            snapshot_recorded += snap_columns["snapshot_recorded"]
            if infra is not None:
                snapshot_hits += 1
            try:
                feats = bao.extract_features(url, infra) if bao else lexical_preview(url, infra, brand_keywords)
            except Exception as exc:
                raise ValueError(f"URL extraction failed for sample_id {sid}: {exc}") from exc
            if list(feats) != FEATURE_NAMES and set(feats) != set(FEATURE_NAMES):
                raise ValueError("Feature set mismatch")
            if any(not isinstance(feats[key], (float, int)) or not math.isfinite(float(feats[key])) for key in FEATURE_NAMES):
                raise ValueError(f"Nonfinite/non-numeric feature at sample_id {sid}")
            dns = (infra or {}).get("dns") or {}
            whois = (infra or {}).get("whois") or {}
            net = (infra or {}).get("network") or {}
            tls = (infra or {}).get("tls") or {}
            def record_count(name: str):
                v = dns.get(name)
                return len(v) if isinstance(v, list) else ""
            frow = {
                "sample_id": sid, "url": url, "domain": host,
                "label": row.get("label") or "", "split": row.get("split") or "",
                "observed_at": observed_at, "collected_at": row.get("collected_at") or "",
                "source_dataset": row.get("source") or "thinh_manifest",
                "source_tier": row.get("tier") or "",
                "label_source": row.get("label_source") or "",
                "channel": row.get("channel") or "",
                "url_validation_status": validation,
                "infrastructure_source": meta["enrichment_source"],
                "lexical_extractor_mode": mode,
                **feats,
                "registrar": whois.get("registrar") or "",
                "asn": net.get("asn") if net.get("asn") is not None else "",
                "as_org": net.get("as_org") or "", "country": net.get("country") or "",
                "ca_name": tls.get("issuer") or "",
                "dns_a_count": record_count("a"),
                "dns_ns_count": record_count("ns"),
                "dns_mx_count": record_count("mx"),
                "dns_status": meta["dns_status"], "rdap_status": meta["rdap_status"],
                "asn_status": meta["asn_status"], "ca_status": meta["ca_status"],
                **snap_columns,
            }
            counts[(str(row.get("split")), str(row.get("label")))] += 1
            for name in meta["missing_infra_fields"].split(";"):
                if name:
                    missing_counts[name] += 1
            writer.writerow(frow)
            mwriter.writerow({
                "sample_id": sid, "domain": host, "observed_at": observed_at,
                "collected_at": row.get("collected_at") or "",
                "source_dataset": row.get("source") or "thinh_manifest",
                "dataset_sha256": source_sha, "url_validation_status": validation,
                "dataset_observation_field": "scraped_at" if row.get("scraped_at") else "observed_at",
                "extractor_version": EXTRACTOR_VERSION, **meta,
            })
    summary = {
        "input": str(input_csv), "source_sha256": source_sha, "feature_sha256": sha256(out_csv),
        "metadata_sha256": sha256(metadata_csv),
        "rows": len(used), "counts_by_split_label": {
            f"{s}/{lab}": n for (s, lab), n in sorted(counts.items())
        },
        "invalid_url_rows": bad_urls, "invalid_url_count": len(bad_urls),
        "accepted_snapshot_rows": snapshot_hits,
        "recorded_snapshot_rows_in_csv": snapshot_recorded,
        "flattened_snapshot_column_count": len(SNAPSHOT_COLUMNS),
        "missing_by_infra_field": dict(missing_counts),
        "mode": mode, "extractor_version": EXTRACTOR_VERSION,
        "historical_enrichment_not_proven": bool(allow_future_snapshots),
    }
    return summary


def self_test() -> None:
    assert len(FEATURE_NAMES) == 30 and len(set(FEATURE_NAMES)) == 30
    a = lexical_preview("https://example.com/login?a=1", None)
    assert list(a) == FEATURE_NAMES
    assert a["has_infra"] == 0 and a["domain_age_days"] == -1
    assert a["dns_ttl"] == -1 and a["cert_age_days"] == -1
    dummy = {"source": "live", "whois": {"domain_age_days": 10, "registrar": "Namecheap"},
             "dns": {"ttl": 120, "a": ["93.184.215.14"], "ns": []},
             "network": {"as_org": "OVH"}, "tls": {"issuer": "Let's Encrypt", "cert_age_days": 2}}
    b = lexical_preview("https://example.com/login?a=1", dummy)
    assert b["has_infra"] == 1 and b["is_domain_under_30d"] == 1
    assert b["missing_ns"] == 1 and b["is_low_ttl"] == 1
    assert b["is_cheap_registrar"] == 1 and b["is_free_ssl"] == 1
    assert b["is_risky_asn"] == 1 and b["is_new_cert"] == 1
    older = "2026-07-13T00:00:00Z"
    later = {"domain": "example.com", "queried_at": "2026-11-04T00:00:00Z", "source": "live", "dns": {"status": "success", "ttl": 55}}
    x, meta = normalize_snapshot(later, older, "example.com", False)
    assert x is None and meta["snapshot_time_relation"] == "after_observation"
    print("PASS: 30 columns, missing sentinels, synthetic infra fixture, future-snapshot guard")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--input", type=Path, help="Thinh/reference CSV or M2 manifest")
    ap.add_argument("--out", type=Path, default=Path("infrastructure_features.csv"))
    ap.add_argument("--metadata", type=Path, default=Path("enrichment_metadata.csv"))
    ap.add_argument("--snapshots", type=Path, help="Optional authorized M3 JSONL snapshots; no live crawling")
    ap.add_argument("--brand-kb", type=Path, default=None, help="Real brand list e.g. data/raw/kb_targets.json")
    ap.add_argument("--mode", choices=("preview", "bao"), default="preview",
                    help="bao = use Bao's exact models.feature_extractor (must be installed)")
    ap.add_argument("--allow-future-snapshots", action="store_true",
                    help="Exploratory only: snapshots newer than observed_at; INVALID for historical E3")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    if args.input is None:
        ap.error("--input required unless --self-test")
    report = generate(args.input, args.out, args.metadata, args.snapshots, args.mode,
                      args.allow_future_snapshots, load_brand_keywords(args.brand_kb))
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
