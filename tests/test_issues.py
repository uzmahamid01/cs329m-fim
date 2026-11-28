"""Tests for ranking raw GitHub issues in the demo."""

import pytest

pytest.importorskip("pydantic")

from fim import demo
from fim.demo import issues


def test_parse_accepts_links_and_short_form_and_drops_duplicates():
    keys, errors = issues.parse(["https://github.com/pallets/flask/issues/12", "pallets/flask#12",
                                 "https://github.com/psf/requests/pull/7", "not an issue"])
    assert keys == [("pallets", "flask", 12), ("psf", "requests", 7)] and len(errors) == 1


def test_issue_text_marks_the_report_unreviewed_and_redacts_severity():
    t = issues.issue_text("flask", "A web framework.", "pallets", "flask", 12,
                          {"title": "RCE in debugger (CVSS 9.8)", "body": "<!-- template -->Steps:\n\n\n\nrun it",
                           "state": "open", "opened": "2026-11-27", "labels": ["security"], "kind": "issue"})
    assert "unreviewed report" in t and "Labels: security" in t and "template" not in t and "9.8" not in t


def test_rank_issues_orders_by_the_reading_and_places_issues_on_the_study_scale(monkeypatch):
    ratings = {1: dict(priority=5, impact=5, exploitability=5, exposure=5),
               2: dict(priority=2, impact=2, exploitability=2, exposure=2),
               3: dict(priority=3, impact=3, exploitability=3, exposure=3)}

    class FakeLLM:
        @staticmethod
        def system_prompt(): return "rubric"
        @staticmethod
        def cache_path(*a, **k): return None
        @staticmethod
        def rate(client, system, text, cache):
            n = int(text.split("#")[1].split(",")[0])
            return {**ratings[n], "confidence": 3, "recognized": False, "notes": f"issue {n}"}

    monkeypatch.setattr(issues, "_client", lambda m: (FakeLLM, None, "m", "p"))
    monkeypatch.setattr(issues, "fetch_issue", lambda o, r, n: {"title": f"bug {n}", "body": "text", "state": "open",
                        "opened": "2026-11-27", "labels": [], "url": f"https://github.com/{o}/{r}/issues/{n}",
                        "kind": "issue", "comments": 0})
    monkeypatch.setattr(demo, "_repo_package", lambda o, r: "pkg")
    monkeypatch.setattr(demo, "_package_signals", lambda p, repo: {"downloads_30d": (1e6, ""), "commits_90d": (10.0, ""),
                                                                   "days_since_release": (30.0, "")})
    monkeypatch.setattr(demo, "_reference_downloads", lambda day: None)
    monkeypatch.setattr(issues.osv, "prior_advisories", lambda *a: 2)
    import tools.common.sources as sources
    monkeypatch.setattr(sources, "package_description", lambda p: "")
    d = issues.rank_issues(["o/r#1", "o/r#2", "o/r#3"], "gpt-oss-120b")
    assert [r["id"] for r in d["results"]] == ["o/r#1", "o/r#3", "o/r#2"]
    assert [r["positions"]["llm"] for r in d["results"]] == [1, 2, 3]
    top = d["results"][0]
    assert top["scale"]["size"] == 40 and 1 <= top["scale"]["position"] <= 40
    assert top["scale"]["range"] and "CVSS base score" in top["scale"]["range"]["measures"]  # no CVSS for an issue
    assert top["parts"]["CVSS"] == 0 and top["parts"]["LLM"] > top["parts"]["package signals"]
    assert any("one package" in n for n in d["notes"])
