"""Cloud safety acceptance tests. Do not rely on external URL content."""
import os
from fastapi.testclient import TestClient
from api.main import app

def test_public_rejects_sensitive_url(monkeypatch):
    monkeypatch.setenv("PHISHVN_PUBLIC_API", "1")
    client = TestClient(app)
    for url in ["https://user:pass@example.com/", "http://127.0.0.1/", "https://localhost/", "https://example.com/?token=secret", "https://example.com/#private"]:
        assert client.post("/v1/public/analyze", json={"url":url}).status_code == 400, url

def test_public_url_only_and_lab_disabled(monkeypatch):
    monkeypatch.setenv("PHISHVN_PUBLIC_API", "1")
    client=TestClient(app)
    assert client.post("/v1/public/analyze", json={"url":"https://example.com/","dom":"secret"}).status_code == 400
    assert client.post("/v1/analyze", json={"url":"https://example.com/","token":"0"*32}).status_code == 404
    response=client.post("/v1/public/analyze", json={"url":"https://example.com/"})
    assert response.status_code == 200
    assert response.json()["is_mock"] is False

def test_website_available():
    client=TestClient(app)
    assert client.get("/").status_code==200
    assert client.get("/health").status_code==200
