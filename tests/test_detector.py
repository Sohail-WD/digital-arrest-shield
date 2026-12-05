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
    assert stages >= detector.UNAMBIGUOUS_STAGES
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


class _FakeModels:
    """Stands in for client.models: fails for the models listed in `fail`."""

    def __init__(self, fail):
        self.fail, self.tried = fail, []

    def generate_content(self, model, contents, config):
        self.tried.append(model)
        if model in self.fail:
            raise RuntimeError("503 UNAVAILABLE")
        return type("R", (), {"text": '{"stages": [], "summary": "ok", "advice": "a"}'})()


def _fake_client(monkeypatch, fail):
    models = _FakeModels(fail)
    monkeypatch.setattr(detector, "_gemini_client", lambda: type("C", (), {"models": models})())
    return models


def test_backup_model_used_when_first_is_overloaded(monkeypatch):
    monkeypatch.setenv("GEMINI_MODELS", "primary,backup")
    models = _fake_client(monkeypatch, fail={"primary"})
    assert detector.gemini_analyze("hello")["summary"] == "ok"
    assert models.tried == ["primary", "backup"]


def test_all_models_failing_falls_back_to_keywords(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    monkeypatch.setenv("GEMINI_MODELS", "primary,backup")
    models = _fake_client(monkeypatch, fail={"primary", "backup"})
    r = analyze(SCAM)
    assert models.tried == ["primary", "backup"]
    assert r["source"] == "keywords" and r["level"] == "danger"


def test_clean_text():
    assert detector.clean_text("  hang\n up\tnow  ", 50) == "hang up now"
    assert detector.clean_text("<script>alert(1)</script>", 50) == "script alert(1) /script"
    assert detector.clean_text("x" * 20, 10) == "x" * 9 + "…"
    assert detector.clean_text(123, 10) is None
    assert detector.clean_text("   ", 10) is None


def test_gemini_output_is_validated_and_cleaned(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    monkeypatch.setattr(detector, "gemini_analyze", lambda t: {
        "stages": ["junk", {"stage": "authority_claim", "evidence": "from <b>CBI</b>\n" + "y" * 1000},
                   {"stage": "made_up", "evidence": "x"}],
        "summary": "s" * 5000, "advice": None, "ask_them": "Which station?\x00"})
    r = analyze("from CBI")
    assert [s["stage"] for s in r["stages"]] == ["authority_claim"]
    assert len(r["stages"][0]["evidence"]) <= detector.MAX_LEN["evidence"]
    assert "<" not in r["stages"][0]["evidence"]
    assert len(r["summary"]) <= detector.MAX_LEN["summary"]
    assert r["advice"]  # missing advice is replaced by the built-in text
    assert r["ask_them"] == "Which station?"


def test_non_object_gemini_result_falls_back(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    monkeypatch.setattr(detector, "gemini_analyze", lambda t: ["not", "an", "object"])
    r = analyze(SCAM)
    assert r["source"] == "keywords" and r["level"] == "danger"


def test_repeated_transcript_uses_cache(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    calls = []

    def fake(t):
        calls.append(t)
        return {"stages": [], "summary": "s", "advice": "a"}

    monkeypatch.setattr(detector, "gemini_analyze", fake)
    analyze("same words")
    analyze("same words")
    analyze("different words")
    assert calls == ["same words", "different words"]


def test_failures_are_not_cached(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    outcomes = [RuntimeError("503"), {"stages": [], "summary": "recovered", "advice": "a"}]

    def flaky(_):
        o = outcomes.pop(0)
        if isinstance(o, Exception):
            raise o
        return o

    monkeypatch.setattr(detector, "gemini_analyze", flaky)
    assert analyze("retry me")["source"] == "keywords"
    assert analyze("retry me")["summary"] == "recovered"


def test_gemini_failure_falls_back_to_keywords(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")

    def boom(_):
        raise RuntimeError("quota exceeded")

    monkeypatch.setattr(detector, "gemini_analyze", boom)
    r = analyze(SCAM)
    assert r["source"] == "keywords"
    assert r["level"] == "danger"
