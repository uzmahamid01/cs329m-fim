"""Tests for the LLM rater: prompt, answer format, provider requests, caching and rate limits."""

import pytest

pytest.importorskip("pydantic")

from tools.analysis import llm


def test_prompt_carries_the_reviewer_rubric_and_no_scores():
    s = llm.system_prompt()
    for q in llm.questions():
        assert q["title"] in s and q["scale"][1] in s
    assert "removed on purpose" in s


def test_case_text_uses_card_fields_only():
    card = {"package": "pkg", "description": "", "disclosed": "2024-01-01", "affected": "<1.2", "fixed": "1.2",
            "cwes": [{"id": "CWE-79", "name": "XSS"}], "title": "t", "details": "d", "fixes": []}
    t = llm.case_text(card)
    assert "CWE-79 XSS" in t and "Fixed in: 1.2" in t and "CVSS" not in t


def test_rating_schema_rejects_out_of_scale():
    ok = dict(priority=5, impact=1, exploitability=3, exposure=4, confidence=3, recognized=False, notes="")
    assert llm.Rating(**ok).priority == 5
    with pytest.raises(Exception):
        llm.Rating(**{**ok, "priority": 6})


def test_combined_rankings_add_exposure_not_priority():
    for name, w in llm.RANKINGS.items():
        if name not in ("llm_only",):
            assert "llm_priority" not in w
    assert llm.RANKINGS["ours + llm_exposure"]["llm_exposure"] == llm.RANKINGS["ours + llm_exposure"]["cvss"]


def test_open_model_request_uses_a_strict_schema_and_the_provider_effort_field():
    b = llm.request_body("openai/gpt-oss-120b", "reasoning_effort", "medium", "sys", "case")
    s = b["response_format"]["json_schema"]["schema"]
    assert b["temperature"] == 0 and b["reasoning_effort"] == "medium"
    assert s["additionalProperties"] is False and set(s["required"]) == set(llm.Rating.model_fields)
    assert "reasoning" in llm.request_body("m", "reasoning", "low", "s", "t")
    fallback = llm.request_body("m", "reasoning_effort", "low", "s", "t", json_schema=False)
    assert fallback["response_format"] == {"type": "json_object"} and "priority" in fallback["messages"][0]["content"]


def test_parse_rating_accepts_a_fenced_answer_and_rejects_bad_values():
    ok = '{"priority": 4, "impact": 3, "exploitability": 5, "exposure": 4, "confidence": 2, "recognized": false, "notes": "x"}'
    assert llm.parse_rating("```json\n" + ok + "\n```").priority == 4
    with pytest.raises(ValueError):
        llm.parse_rating(ok.replace('"priority": 4', '"priority": 9'))
    with pytest.raises(ValueError):
        llm.parse_rating("I think it is high priority.")


def test_open_model_files_and_cache_are_kept_apart_from_claude():
    assert llm.slug(llm.MODEL) == "" and llm.slug("openai/gpt-oss-120b") == "_gpt-oss-120b"
    assert llm.slug("openai/gpt-oss-120b", "high") == "_gpt-oss-120b_high"
    assert llm.cache_path("C001", "text", 0, "openai/gpt-oss-120b", "groq", "medium") == \
        llm.cache_path("C001", "text", 0, "openai/gpt-oss-120b", "groq")  # old caches still match
    assert llm.cache_path("C001", "text", 0, "openai/gpt-oss-120b", "groq", "high").parent != \
        llm.cache_path("C001", "text", 0, "openai/gpt-oss-120b", "groq").parent
    a = llm.cache_path("C001", "text", 0)
    b = llm.cache_path("C001", "text", 0, "openai/gpt-oss-120b", "groq")
    c = llm.cache_path("C001", "text", 0, "openai/gpt-oss-120b", "openrouter")
    assert len({a.parent, b.parent, c.parent}) == 3


def test_complete_falls_back_when_the_provider_rejects_json_schema(monkeypatch):
    class Resp:
        def __init__(self, code, payload=None, text=""):
            self.status_code, self._p, self.text, self.headers = code, payload, text, {}
        def json(self): return self._p
        def raise_for_status(self): assert self.status_code < 400
    answer = {"choices": [{"finish_reason": "stop", "message": {"content":
              '{"priority": 2, "impact": 2, "exploitability": 2, "exposure": 1, "confidence": 3, "recognized": false, "notes": ""}'}}],
              "usage": {"prompt_tokens": 10, "completion_tokens": 5}}
    calls = []
    client = llm.OpenAICompatible.__new__(llm.OpenAICompatible)
    client.model, client.provider, client.effort, client.effort_param = "m", "groq", "low", "reasoning_effort"
    def post(body):
        calls.append(body["response_format"]["type"])
        return Resp(400, text="response_format json_schema not supported") if len(calls) == 1 else Resp(200, answer)
    client._post = post
    out = client.complete("s", "t")
    assert calls == ["json_schema", "json_object"] and out["priority"] == 2 and out["input_tokens"] == 10


def test_token_pace_counts_a_minute_window_and_replaces_estimates():
    pace = llm.TokenPace(1000)
    a = pace.book(400)
    pace.book(400)                       # still under 1000: no wait
    assert pace._used(a[0]) == 800
    pace.settle(a, 100)                  # real usage replaces the estimate
    assert pace._used(a[0]) == 500
    assert llm.TokenPace(0).book(10**6) is None  # 0 = no pacing


def test_a_daily_cap_fails_at_once_instead_of_retrying(monkeypatch):
    class Resp:
        status_code, headers = 429, {"retry-after": "460"}
        text = '{"error":{"message":"Rate limit reached ... on tokens per day (TPD): Limit 200000"}}'
        def json(self): return {}
    client = llm.OpenAICompatible.__new__(llm.OpenAICompatible)
    client.base, client.pace = "x", llm.TokenPace(0)
    calls = []
    client.session = type("S", (), {"post": lambda self, *a, **k: calls.append(1) or Resp()})()
    monkeypatch.setattr(llm.time, "sleep", lambda s: (_ for _ in ()).throw(AssertionError("should not wait")))
    assert client._post({"messages": []}).status_code == 429 and len(calls) == 1
