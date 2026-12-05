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


@pytest.mark.parametrize("body", [{}, {"transcript": ""}, {"transcript": "   "}, {"transcript": 123}, ["x"]])
def test_analyze_rejects_bad_input(client, body):
    r = client.post("/api/analyze", json=body)
    assert r.status_code == 400
    assert "error" in r.get_json()


def test_analyze_requires_json_content_type(client):
    r = client.post("/api/analyze", data="transcript=hello")
    assert r.status_code == 415


def test_api_responses_are_not_cached_and_hardened(client):
    r = client.post("/api/analyze", json={"transcript": "hello"})
    assert r.headers["Cache-Control"] == "no-store"
    assert "max-age" in r.headers["Strict-Transport-Security"]
    assert r.headers["Cross-Origin-Opener-Policy"] == "same-origin"


def test_unknown_route_returns_json_404(client):
    r = client.get("/nope")
    assert r.status_code == 404
    assert r.get_json() == {"error": "Not found."}


def test_rate_limit_memory_is_bounded(client, monkeypatch):
    monkeypatch.setattr(app_module, "MAX_TRACKED_IPS", 5)
    for i in range(20):
        app_module._hits[f"10.0.0.{i}"]  # empty entries, as left behind by old IPs
    app_module.rate_limited("1.2.3.4")
    assert len(app_module._hits) <= 6


def test_health_check(client):
    assert client.get("/healthz").get_json() == {"status": "ok"}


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


def test_rate_limit_cannot_be_bypassed_by_spoofing_forwarded_for(client):
    # The platform's proxy appends the real client IP last; a spoofed value in front is ignored.
    for i in range(app_module.RATE_LIMIT):
        r = client.post("/api/analyze", json={"transcript": "hello"},
                        headers={"X-Forwarded-For": f"10.0.0.{i}, 203.0.113.7"})
        assert r.status_code == 200
    r = client.post("/api/analyze", json={"transcript": "hello"},
                    headers={"X-Forwarded-For": "10.9.9.9, 203.0.113.7"})
    assert r.status_code == 429
