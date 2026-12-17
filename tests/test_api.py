import json, os
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from api import main
TOKEN = "T" * 40
@pytest.fixture(autouse=True)
def setup(monkeypatch):
    monkeypatch.setenv("PHISHVN_API_TOKEN", TOKEN)
    main._RATE_EVENTS.clear()
@pytest.fixture
def client():
    return TestClient(main.app)
def payload(**kwargs):
    return {"token": TOKEN, "url": "https://example.com", **kwargs}
def test_health(client):
    r=client.get('/health'); assert r.status_code==200; assert r.json()['version']['api']=='1.0.0'
def test_real_result(client):
    r=client.post('/v1/analyze',json=payload()); assert r.status_code==200
    data=r.json()
    # Sau tích hợp detector thật: is_mock phải là False
    assert data['is_mock'] is False
    assert 0.0 <= data['confidence'] <= 1.0
    assert isinstance(data['is_phishing'], bool)
    assert len(data['reasons']) > 0
    assert data['reasons'][0]['code'] != 'MOCK_NOT_AI'
def test_token(client):
    r=client.post('/v1/analyze',json=payload(token='X'*40)); assert r.status_code==400; assert r.json()['error']['code']=='INVALID_TOKEN'
def test_missing_token_config(client,monkeypatch):
    monkeypatch.delenv('PHISHVN_API_TOKEN'); assert client.post('/v1/analyze',json=payload()).status_code==500
def test_bad_url(client):
    r=client.post('/v1/analyze',json=payload(url='file:///etc/passwd')); assert r.status_code==400
def test_no_fetch_ssrf(client,monkeypatch):
    import socket
    def fail(*a,**kw): raise AssertionError('network access forbidden')
    monkeypatch.setattr(socket,'getaddrinfo',fail)
    r=client.post('/v1/analyze',json=payload(url='http://169.254.169.254/latest/meta-data/'))
    # Detector không được thực hiện network call — phải trả 200 bình thường
    assert r.status_code==200
def test_dom_limit(client):
    r=client.post('/v1/analyze',json=payload(dom='x'*1_000_001)); assert r.status_code==400
def test_body_limit(client):
    r=client.post('/v1/analyze',content=b'x'*6_000_001,headers={'content-type':'application/json'}); assert r.status_code==413
def test_image(client):
    r=client.post('/v1/analyze',json=payload(viewport_image={'mime':'image/png','data_base64':'!!!'})); assert r.status_code==400
def test_rate_limit(client):
    for _ in range(60): assert client.post('/v1/analyze',json=payload()).status_code==200
    r=client.post('/v1/analyze',json=payload()); assert r.status_code==429
def test_contract(client):
    from jsonschema import Draft202012Validator

    contract = json.loads(
        (Path(__file__).parents[1] / "contracts" / "api-contract.json")
        .read_text(encoding="utf-8")
    )

    for name in ("AnalyzeRequest", "AnalyzeResponse", "ErrorResponse"):
        Draft202012Validator.check_schema(contract["schemas"][name])

    schema = contract["schemas"]["AnalyzeResponse"]
    result = client.post("/v1/analyze", json=payload()).json()
    Draft202012Validator(schema).validate(result)

    assert "POST /v1/analyze" in contract["endpoints"]