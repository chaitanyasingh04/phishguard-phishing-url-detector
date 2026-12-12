import pytest
from fastapi.testclient import TestClient

from phishdetect import predict as engine


@pytest.fixture()
def client(trained_model, monkeypatch):
    monkeypatch.setenv("PHISH_MODEL_PATH", str(trained_model))
    engine.reset_cache()
    from phishdetect.api import app
    return TestClient(app)


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["model_loaded"] is True


def test_phishing_vs_benign(client):
    bad = client.post("/predict", json={"url": "http://paypal.secure-login-ab12.top/verify/x.php"}).json()
    good = client.post("/predict", json={"url": "https://github.com/python/cpython"}).json()
    assert bad["score"] > good["score"]
    assert bad["verdict"] in {"phishing", "suspicious"}
    assert good["verdict"] == "likely_safe"
    assert bad["parts"]["registered_domain"] == "secure-login-ab12.top"


def test_batch(client):
    r = client.post("/predict/batch", json={"urls": ["https://python.org", "http://1.2.3.4/login"]})
    assert r.status_code == 200 and len(r.json()["results"]) == 2


def test_validation(client):
    assert client.post("/predict", json={"url": ""}).status_code == 422
    assert client.post("/predict", json={"url": "a" * 3000}).status_code == 422


def test_missing_model_returns_503(monkeypatch, tmp_path):
    monkeypatch.setenv("PHISH_MODEL_PATH", str(tmp_path / "nope.joblib"))
    engine.reset_cache()
    from phishdetect.api import app
    assert TestClient(app).post("/predict", json={"url": "example.com"}).status_code == 503
