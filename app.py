"""Digital Arrest Shield web server: serves the page and the /api/analyze endpoint."""

from __future__ import annotations

import logging
import time
from collections import defaultdict, deque

from flask import Flask, Response, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from detector import MAX_TRANSCRIPT_CHARS, analyze

logging.basicConfig(level=logging.INFO)

app = Flask(__name__, static_folder="static", static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024  # transcripts are small; reject large bodies early
# Trust exactly one proxy hop (the hosting platform's) for the client IP, so a client can't
# spoof X-Forwarded-For to dodge the rate limit.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)  # type: ignore[method-assign]

RATE_LIMIT = 30  # requests per IP per minute
RATE_WINDOW_S = 60
MAX_TRACKED_IPS = 10_000
# shortcut: in-memory, per-process rate limit; move to Redis/Cloud Armor if run on several instances.
_hits: defaultdict[str, deque[float]] = defaultdict(deque)


def rate_limited(ip: str) -> bool:
    """Sliding-window limit of RATE_LIMIT requests per RATE_WINDOW_S seconds per IP."""
    now = time.monotonic()
    if len(_hits) > MAX_TRACKED_IPS:  # bound memory: forget IPs with no recent requests
        for stale in [k for k, q in _hits.items() if not q or now - q[-1] > RATE_WINDOW_S]:
            del _hits[stale]
    q = _hits[ip]
    while q and now - q[0] > RATE_WINDOW_S:
        q.popleft()
    if len(q) >= RATE_LIMIT:
        return True
    q.append(now)
    return False


@app.after_request
def security_headers(resp: Response) -> Response:
    """Hardening headers on every response."""
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "microphone=(self), camera=(), geolocation=()"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"  # call transcripts must never be cached
    return resp


@app.get("/")
def index() -> Response:
    """The single-page app."""
    return send_from_directory(app.static_folder or "static", "index.html")


@app.get("/healthz")
def health() -> dict[str, str]:
    """Liveness check for the hosting platform."""
    return {"status": "ok"}


@app.post("/api/analyze")
def api_analyze() -> tuple[Response, int] | Response:
    """Analyse a call transcript: JSON in ({"transcript": str}), risk analysis JSON out."""
    if rate_limited(request.remote_addr or "unknown"):
        return jsonify(error="Too many requests. Please wait a minute."), 429
    if not request.is_json:
        return jsonify(error="Content-Type must be application/json."), 415

    data = request.get_json(silent=True)
    transcript = data.get("transcript") if isinstance(data, dict) else None
    if not isinstance(transcript, str) or not transcript.strip():
        return jsonify(error="Send JSON with a non-empty 'transcript' string."), 400
    # Keep the most recent part of long calls: that is where the money demand usually comes.
    transcript = transcript.strip()[-MAX_TRANSCRIPT_CHARS:]

    return jsonify(analyze(transcript))


@app.errorhandler(HTTPException)
def http_error(e: HTTPException) -> tuple[Response, int]:
    """JSON errors (404, 405, 413, ...) without stack traces or HTML."""
    messages = {404: "Not found.", 413: "Request too large."}
    code = e.code or 500
    return jsonify(error=messages.get(code, e.name)), code


if __name__ == "__main__":
    app.run(debug=False, port=5000)
