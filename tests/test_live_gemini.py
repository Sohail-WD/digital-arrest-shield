"""End-to-end check against the real Gemini API.

Skipped unless GEMINI_API_KEY is set (CI has no key). Run locally with:
    $env:GEMINI_API_KEY="..."; python -m pytest tests/test_live_gemini.py --no-cov
"""

import os

import pytest

from detector import analyze

pytestmark = pytest.mark.skipif(not os.environ.get("GEMINI_API_KEY"), reason="needs GEMINI_API_KEY")

DEMO_SCAM = (
    "This is Inspector Vikram Singh from Mumbai Cyber Crime. A parcel in your name was seized by customs. "
    "It contains drugs. You are now under digital arrest. Do not disconnect this video call. "
    "Do not tell anyone in your family. Transfer your savings to the RBI verification account."
)
GENUINE = "Hi Amma, I reached the hostel safely. My exams start Monday. I'll call you after dinner."


def _live(transcript):
    r = analyze(transcript)
    if r["source"] != "gemini":
        pytest.skip("Gemini unavailable right now (overloaded or quota); the keyword fallback answered")
    return r


def test_gemini_flags_real_scam_with_evidence_and_question():
    r = _live(DEMO_SCAM)
    assert r["level"] == "danger"
    assert len(r["stages"]) >= 4
    assert all(s["evidence"] for s in r["stages"])
    assert r["ask_them"] and r["summary"]


def test_gemini_does_not_flag_genuine_call():
    assert _live(GENUINE)["level"] == "safe"
