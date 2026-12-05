"""Digital Arrest Shield web server."""

import logging
import time
from collections import defaultdict, deque

from flask import Flask, jsonify, request, send_from_directory

from detector import MAX_TRANSCRIPT_CHARS, analyze

logging.basicConfig(level=logging.INFO)

app = Flask(__name__, static_folder="static", static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024  # transcripts are small; reject large bodies early

RATE_LIMIT = 30  # requests per IP per minute
# shortcut: in-memory, per-process rate limit; move to Redis/Cloud Armor if run on several instances.
_hits = defaultdict(deque)


def rate_limited(ip):
    now = time.monotonic()
    q = _hits[ip]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= RATE_LIMIT:
        return True
    q.append(now)
    return False


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "microphone=(self), camera=()"
    return resp


@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/healthz")
def health():
    return {"status": "ok"}


@app.post("/api/analyze")
def api_analyze():
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip()
    if rate_limited(ip):
        return jsonify(error="Too many requests. Please wait a minute."), 429

    data = request.get_json(silent=True)
    transcript = data.get("transcript") if isinstance(data, dict) else None
    if not isinstance(transcript, str) or not transcript.strip():
        return jsonify(error="Send JSON with a non-empty 'transcript' string."), 400
    # Keep the most recent part of long calls: that is where the money demand usually comes.
    transcript = transcript.strip()[-MAX_TRANSCRIPT_CHARS:]

    return jsonify(analyze(transcript))


if __name__ == "__main__":
    app.run(debug=False, port=5000)
