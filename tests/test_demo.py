"""Tests for the demo: the percentile scale, version checks, positions and missing-value ranges."""

import pandas as pd
import pytest

from fim import demo, signals

COLS = [m.name for m in signals.MEASURES]


def frame(rows):
    return pd.DataFrame(rows).reindex(columns=COLS).astype(float)


def test_ruler_is_a_percentile_on_the_reference_and_respects_direction():
    ref = frame([{"cvss": c, "commits_90d": c} for c in (2, 4, 6, 8)])
    raw = frame([{"cvss": 6, "commits_90d": 6}, {"cvss": 10, "commits_90d": 10}, {"cvss": None}])
    z = demo.ruler(raw, ref)
    assert z.loc[0, "cvss"] == pytest.approx((2 + 0.5) / 4)        # ties count half
    assert z.loc[1, "cvss"] == 1.0                                 # beyond the reference: top
    assert z.loc[0, "commits_90d"] == pytest.approx(1 - 2.5 / 4)   # fewer commits = more urgent
    assert pd.isna(z.loc[2, "cvss"])                               # missing stays missing


def test_ruler_keeps_order_regardless_of_how_many_inputs():
    ref = frame([{"cvss": c} for c in range(1, 11)])
    two = demo.ruler(frame([{"cvss": 5.0}, {"cvss": 5.5}]), ref)["cvss"]
    assert two[1] - two[0] < 0.2  # a small gap stays small, unlike within-input rank (0 vs 1)


def adv(*branches, name="p"):
    return {"id": "X", "affected": [{"package": {"name": name, "ecosystem": "PyPI"},
                                     "ranges": [{"type": "ECOSYSTEM", "events": list(b)}]} for b in branches]}


def test_affects_checks_every_branch():
    v = adv([{"introduced": "0"}, {"fixed": "1.2"}], [{"introduced": "2.0"}, {"fixed": "2.3"}])
    assert demo._affects(v, "p", "1.1")
    assert not demo._affects(v, "p", "1.5")
    assert demo._affects(v, "p", "2.2")
    assert not demo._affects(v, "p", "2.3")


@pytest.mark.parametrize("text,kind", [
    ("GHSA-27mf-ghqm-j3j8", "id"), ("https://osv.dev/vulnerability/PYSEC-2024-12", "id"),
    ("cve-2024-28219", "id"), ("https://github.com/aio-libs/aiohttp", "repo"),
    ("pillow==9.0.0", "spec"), ("Flask_AppBuilder", "spec"),
])
def test_input_forms(text, kind):
    is_id = bool(demo.ID.search(text))
    assert (kind == "id") == is_id
    if not is_id:
        assert (kind == "repo") == bool(demo.REPO.search(text))
        if kind == "spec":
            assert demo.SPEC.match(text)


def test_bad_input_is_reported_not_raised():
    items, notes, errors = demo.resolve(["???"])
    assert items == [] and len(errors) == 1


def test_llm_columns_count_higher_as_more_urgent_on_the_ruler():
    ref = pd.DataFrame({"llm_exposure": [1.0, 2.0, 3.0, 4.0]})
    z = demo.ruler(pd.DataFrame({"llm_exposure": [4.0, 1.0]}), ref)["llm_exposure"]
    assert z[0] > z[1]


def test_equal_scores_share_a_position_and_missing_has_none():
    p = demo._positions(pd.Series({"a": 9.8, "b": 9.8, "c": 5.0, "d": None}, dtype=float))
    assert p["a"] == p["b"] == 1 and p["c"] == 3 and pd.isna(p["d"])


def test_bare_package_is_checked_against_the_latest_release(monkeypatch):
    old = adv([{"introduced": "0"}, {"fixed": "2.0"}]) | {"id": "GHSA-old", "aliases": []}
    new = adv([{"introduced": "0"}, {"fixed": "3.1"}]) | {"id": "GHSA-new", "aliases": []}
    monkeypatch.setattr(demo.pypi, "project", lambda p: {"info": {"name": p}})
    monkeypatch.setattr(demo, "_live_vulns", lambda p: [old, new])
    monkeypatch.setattr(demo, "_latest_version", lambda p: "3.0")
    monkeypatch.setattr(demo.osv, "disclosure_date", lambda v: pd.Timestamp("2024-01-01", tz="UTC"))
    chosen, note = demo._package_advisories("p", None)
    assert [v["id"] for v in chosen] == ["GHSA-new"] and "latest release, 3.0" in note


def test_missing_range_spans_least_to_most_urgent():
    ref_scores = pd.Series([0.1, 0.4, 0.6, 0.9])
    row = pd.DataFrame([{"cvss": None, "downloads_30d": 0.5}])
    scorer = lambda x: x.fillna(0).mean(axis=1)
    r = demo._missing_range(row, ["cvss", "downloads_30d"], {"cvss", "downloads_30d"}, scorer, ref_scores)
    assert r["best"] < r["worst"] and r["measures"] == ["CVSS base score"]
    assert demo._missing_range(row, ["cvss"], set(), scorer, ref_scores) is None  # no study data: not counted
