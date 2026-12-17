from pathlib import Path
import pytest
from sandbox.provider import CachedInfrastructureProvider, infrastructure_provider
from sandbox.interface import InfrastructureProvider


def test_provider_conforms_to_interface():
    assert isinstance(infrastructure_provider, InfrastructureProvider)


def test_lookup_known_brand_domain():
    data = infrastructure_provider.lookup_cached(domain="vietcombank.com.vn")
    assert data is not None
    assert "dns" in data
    assert "whois" in data
    assert "tls" in data
    assert data["whois"]["domain_age_days"] >= 365


def test_lookup_subdomain_matches_parent():
    data = infrastructure_provider.lookup_cached(domain="ebank.techcombank.com.vn")
    assert data is not None
    assert data["domain"] == "techcombank.com.vn"


def test_lookup_unknown_domain_returns_none():
    data = infrastructure_provider.lookup_cached(domain="unknown-unregistered-test-xyz.top")
    assert data is None
