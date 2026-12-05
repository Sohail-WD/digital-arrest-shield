import pytest

import app as app_module


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    app_module._hits.clear()
    return app_module.app.test_client()


def test_index_served_with_security_headers(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Digital Arrest Shield" in r.data
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_analyze_scam(client):
    r = client.post("/api/analyze", json={"transcript": "You are under digital arrest by CBI. Transfer money now and do not tell anyone."})
    assert r.status_code == 200
    assert r.get_json()["level"] == "danger"


@pytest.mark.parametrize("body", [None, {}, {"transcript": ""}, {"transcript": "   "}, {"transcript": 123}, ["x"]])
def test_analyze_rejects_bad_input(client, body):
    r = client.post("/api/analyze", json=body) if body is not None else client.post("/api/analyze", data="not json")
    assert r.status_code == 400


def test_oversized_body_rejected(client):
    r = client.post("/api/analyze", json={"transcript": "a" * 40_000})
    assert r.status_code == 413


def test_long_transcript_keeps_latest_part(client, monkeypatch):
    seen = {}
    monkeypatch.setattr(app_module, "analyze", lambda t: seen.setdefault("t", t) and {"ok": True})
    client.post("/api/analyze", json={"transcript": "x" * 7000 + "END"})
    assert len(seen["t"]) == app_module.MAX_TRANSCRIPT_CHARS
    assert seen["t"].endswith("END")


def test_rate_limit(client):
    for _ in range(app_module.RATE_LIMIT):
        assert client.post("/api/analyze", json={"transcript": "hello"}).status_code == 200
    assert client.post("/api/analyze", json={"transcript": "hello"}).status_code == 429
