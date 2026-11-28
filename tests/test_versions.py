"""Tests for reading affected and fixed versions from advisories."""

from fim.collect import osv


def adv(*branches, name="sentry-sdk"):
    return {"affected": [{"package": {"name": name, "ecosystem": "PyPI"},
                          "ranges": [{"type": "ECOSYSTEM", "events": list(b)}]} for b in branches]}


def test_keeps_every_branch_with_lower_bounds():
    v = adv([{"introduced": "2.0.0a1"}, {"fixed": "2.8.0"}], [{"introduced": "0"}, {"fixed": "1.45.1"}])
    assert osv.version_ranges(v, "sentry-sdk") == [(None, "1.45.1", None), ("2.0.0a1", "2.8.0", None)]
    assert osv.fixed_versions(v, "sentry-sdk") == ["1.45.1", "2.8.0"]
    assert osv.affected_text(osv.version_ranges(v, "sentry-sdk")) == "<1.45.1; >=2.0.0a1, <2.8.0"


def test_lower_bound_and_versions_sort_numerically():
    v = adv([{"introduced": "4.4.0"}, {"fixed": "4.4.3"}], [{"introduced": "4.2.0"}, {"fixed": "4.3.6"}],
            [{"introduced": "4.5.0"}, {"fixed": "4.5.10"}], name="redis")
    assert osv.fixed_versions(v, "redis") == ["4.3.6", "4.4.3", "4.5.10"]
    assert osv.affected_text(osv.version_ranges(v, "redis")) == ">=4.2.0, <4.3.6; >=4.4.0, <4.4.3; >=4.5.0, <4.5.10"


def test_last_affected_open_ended_and_name_normalization():
    v = adv([{"introduced": "1.0"}, {"last_affected": "1.4"}], [{"introduced": "2.0"}], name="Flask_AppBuilder")
    assert osv.affected_text(osv.version_ranges(v, "flask-appbuilder")) == ">=1.0, <=1.4; >=2.0"
    assert osv.fixed_versions(v, "flask-appbuilder") == []


def test_multiple_fix_events_in_one_range():
    v = adv([{"introduced": "0"}, {"fixed": "1.2"}, {"introduced": "2.0"}, {"fixed": "2.3"}], name="p")
    assert osv.affected_text(osv.version_ranges(v, "p")) == "<1.2; >=2.0, <2.3"
