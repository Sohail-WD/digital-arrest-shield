import detector
from detector import analyze, keyword_scan, level_for, score_stages

SCAM = ("This is Inspector Singh from CBI. Your Aadhaar is linked to a money laundering case. "
        "You are under digital arrest. Do not disconnect this call and do not tell your family. "
        "Transfer your savings to the RBI verification account.")
GENUINE = [
    "Hi Amma, I reached the hostel safely. Will call you after dinner.",
    "Your Swiggy order is out for delivery and will arrive in 10 minutes.",
    "This is a reminder from Sunrise Dental Clinic about your appointment tomorrow at 4 pm.",
]


def test_score_and_levels():
    assert score_stages([]) == 0
    assert score_stages(["authority_claim", "authority_claim"]) == 20  # duplicates count once
    assert score_stages(list(detector.STAGES)) == 100  # capped
    assert score_stages(["unknown"]) == 0
    assert level_for(0) == "safe"
    assert level_for(30) == "caution"
    assert level_for(60) == "danger"


def test_keyword_scan_finds_all_stages_in_scam():
    assert set(keyword_scan(SCAM)) == set(detector.STAGES)


def test_keyword_fallback_flags_scam_as_danger(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    r = analyze(SCAM)
    assert r["level"] == "danger"
    assert r["source"] == "keywords"
    assert r["say_this"]
    assert all(s["evidence"] for s in r["stages"])


def test_genuine_calls_are_safe_with_fallback(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    for text in GENUINE:
        r = analyze(text)
        assert r["level"] == "safe", (text, r["stages"])
        assert r["say_this"] is None


def test_gemini_result_is_used(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    monkeypatch.setattr(detector, "gemini_analyze", lambda t: {
        "stages": [{"stage": "authority_claim", "evidence": "from CBI"},
                   {"stage": "money_or_data_request", "evidence": "transfer your savings"},
                   {"stage": "not_a_stage", "evidence": "ignored"}],
        "summary": "Caller pretends to be CBI and wants money.",
        "advice": "Hang up.",
    })
    r = analyze("from CBI ... transfer your savings")
    assert r["source"] == "gemini"
    assert [s["stage"] for s in r["stages"]] == ["authority_claim", "money_or_data_request"]
    assert r["risk_score"] == 50
    assert r["summary"] == "Caller pretends to be CBI and wants money."


def test_keywords_fill_unambiguous_stages_gemini_missed(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    monkeypatch.setattr(detector, "gemini_analyze", lambda t: {
        "stages": [{"stage": "authority_claim", "evidence": "from CBI"}], "summary": "s", "advice": "a"})
    r = analyze(SCAM)
    stages = {s["stage"] for s in r["stages"]}
    assert detector.UNAMBIGUOUS_STAGES <= stages
    assert "money_or_data_request" not in stages  # broad keywords don't override Gemini's judgement
    assert r["level"] == "danger"


def test_every_stage_has_script_entry():
    assert list(detector.SCRIPT) == list(detector.STAGES)


def test_timeline_next_move_and_fallback_question(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    r = analyze("This is Inspector Singh from CBI. You will be arrested today.")
    reached = [t["stage"] for t in r["timeline"] if t["reached"]]
    assert reached == ["authority_claim", "arrest_threat"]
    assert len(r["timeline"]) == len(detector.STAGES)
    # furthest stage reached is the arrest threat, so the next move is isolation
    assert r["next_move"] == detector.SCRIPT["arrest_threat"][1]
    assert r["ask_them"] == detector.SCRIPT["arrest_threat"][2]


def test_safe_call_has_no_prediction_or_question(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    r = analyze(GENUINE[0])
    assert r["next_move"] is None and r["ask_them"] is None
    assert not any(t["reached"] for t in r["timeline"])


def test_gemini_question_preferred_over_fallback(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    monkeypatch.setattr(detector, "gemini_analyze", lambda t: {
        "stages": [{"stage": "authority_claim", "evidence": "from CBI"}],
        "summary": "s", "advice": "a", "ask_them": "Which CBI office are you calling from?"})
    assert analyze("from CBI")["ask_them"] == "Which CBI office are you calling from?"


def test_gemini_empty_question_uses_fallback(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    monkeypatch.setattr(detector, "gemini_analyze", lambda t: {
        "stages": [{"stage": "authority_claim", "evidence": "from CBI"}],
        "summary": "s", "advice": "a", "ask_them": "  "})
    assert analyze("from CBI")["ask_them"] == detector.SCRIPT["authority_claim"][2]


def test_gemini_failure_falls_back_to_keywords(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")

    def boom(_):
        raise RuntimeError("quota exceeded")

    monkeypatch.setattr(detector, "gemini_analyze", boom)
    r = analyze(SCAM)
    assert r["source"] == "keywords"
    assert r["level"] == "danger"
