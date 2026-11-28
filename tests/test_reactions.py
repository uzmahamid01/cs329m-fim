"""Tests for the GitHub-reactions analysis."""

import pandas as pd

from tools.analysis import reactions


def test_threads_join_linked_issues_and_the_prs_of_fix_commits(monkeypatch):
    monkeypatch.setattr(reactions, "pages", lambda url: [{"number": 7}] if "/commits/abc1234/pulls" in url else [])
    v = {"references": [{"url": "https://github.com/Org/Repo/issues/3"},
                        {"url": "https://github.com/org/repo/pull/7"},
                        {"url": "https://github.com/org/repo/commit/abc1234"},
                        {"url": "https://example.com/blog"}]}
    assert reactions.threads(v) == {("org/repo", 3), ("org/repo", 7)}


def test_activity_counts_only_the_window_and_nets_thumbs(monkeypatch):
    early, late = "2024-01-05T00:00:00Z", "2024-03-01T00:00:00Z"
    data = {"reactions": [{"content": "+1", "created_at": early}, {"content": "-1", "created_at": early},
                          {"content": "+1", "created_at": early}, {"content": "+1", "created_at": late}],
            "comments": [{"created_at": early}, {"created_at": late}]}
    monkeypatch.setattr(reactions, "pages", lambda url: data[url.rsplit("/", 1)[1]])
    a = reactions.activity("o/r", 1, pd.Timestamp("2024-01-31", tz="UTC"))
    assert a == {"net_reactions": 1, "reactions": 3, "comments": 1}
