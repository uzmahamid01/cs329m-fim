"""Tests for the leakage-safe view, the stability analysis and the conflict-case draw."""

import numpy as np
import pandas as pd
import pytest

from fim import baselines, candidates, cases, labels, signals, stability
from fim import score as scoring
from tests.test_score import raw_frame

PRIMARY = signals.VIEWS["primary"]


def test_primary_view_is_exactly_the_historical_measures():
    assert set(PRIMARY) == {"cvss", "downloads_30d", "commits_90d", "days_since_release", "prior_advisories"}
    assert set(signals.VIEWS["full"]) == {m.name for m in signals.MEASURES}


def test_primary_view_gives_snapshot_measures_and_votes_no_weight():
    norm = scoring.normalize(raw_frame(), "rank")
    s, contrib = scoring.score(norm, {g: 1 for g in signals.GROUPS}, allowed=PRIMARY)
    for name in ("dependents", "scorecard", "net_votes"):
        assert (contrib[name] == 0).all()
    w = scoring.measure_weights({g: 1 for g in signals.GROUPS}, PRIMARY)
    assert w.sum() == pytest.approx(1)
    assert w["downloads_30d"] == pytest.approx(0.25)  # reach keeps its full weight on downloads alone


def test_primary_view_baselines_and_ablations():
    assert set(baselines.baselines(PRIMARY)) == {"cvss_only", "reach_only"}
    abl = baselines.ablations({g: 1 for g in signals.GROUPS}, PRIMARY)
    assert set(abl) == {"without_severity", "without_reach", "without_maintainer_activity", "without_vulnerability_history"}


def _norm(n=30, seed=1):
    rng = np.random.default_rng(seed)
    raw = pd.DataFrame({m.name: rng.random(n) for m in signals.MEASURES},
                       index=pd.Index([f"c{i:02d}" for i in range(n)], name="case_id"))
    return scoring.normalize(raw, "rank")


def test_stability_no_perturbation_is_fully_stable():
    t = stability.analyze(_norm(), {"severity": 1, "reach": 1}, allowed=PRIMARY, r=0.0, samples=20)
    assert set(t["top10_share"]) <= {0.0, 1.0}
    assert not t.unstable.any()
    assert (t.rank_p05 == t.base_rank).all()


def test_stability_perturbation_flags_boundary_cases():
    t = stability.analyze(_norm(), {g: 1 for g in signals.GROUPS}, allowed=PRIMARY, r=0.5, samples=300)
    assert t.unstable.any()
    summary = stability.summary(t)
    assert 0 <= summary["base_top10_robust"] <= 10


def test_conflict_score_is_high_when_severity_and_reach_disagree():
    norm = pd.DataFrame({"cvss": [1.0, 1.0, 0.0], "downloads_30d": [0.0, 1.0, 0.5],
                         "commits_90d": [1.0, 1.0, 0.5], "days_since_release": [1.0, 1.0, 0.5],
                         "prior_advisories": [1.0, 1.0, 0.5]}, index=["hi_sev_no_reach", "agree", "mid"])
    c = candidates.conflict_scores(norm)
    assert c["hi_sev_no_reach"] == pytest.approx(1.0)
    assert c["agree"] == pytest.approx(0.0)


def test_stratify_mixes_strata_caps_projects_and_splits_by_project():
    pool = pd.DataFrame({
        "case_id": [f"P{i:02d}" for i in range(80)], "osv_id": [f"G{i}" for i in range(80)], "cve": "",
        "package": [f"p{i % 40}" for i in range(80)], "repo_url": "", "disclosure_date": "2021-01-01",
        "affected": "", "fixed_version": "1", "project": [f"o/p{i % 40}" for i in range(80)], "split": "dev",
    })
    conflict = pd.Series(np.linspace(1, 0, 80), index=pool.case_id)
    out = candidates.stratify(pool, conflict, n=40, n_conflict=12)
    assert len(out) == 40 and (out.stratum == "conflict").sum() == 12
    assert out.project.value_counts().max() <= 2
    cases.validate(out)
    by = out.groupby("split").stratum.value_counts().unstack(fill_value=0)
    assert (by["conflict"] > 0).all(), "conflict cases appear in both splits"
    assert out[out.stratum == "conflict"].conflict.min() > conflict.median()


def test_stratify_skips_same_package_same_day_pairs():
    pool = pd.DataFrame({
        "case_id": ["A", "B", "C"], "osv_id": ["G1", "G2", "G3"], "cve": "", "package": ["redis", "redis", "x"],
        "repo_url": "", "disclosure_date": ["2023-03-26T19:15:00Z", "2023-03-26T19:15:00Z", "2022-01-01"],
        "affected": "", "fixed_version": "1", "project": ["redis/redis-py", "redis/redis-py", "o/x"], "split": "dev",
    })
    out = candidates.stratify(pool, pd.Series([0.9, 0.8, 0.1], index=["A", "B", "C"]), n=3, n_conflict=2)
    assert (out.package == "redis").sum() == 1


def test_relevance_uses_priority_when_present():
    df = pd.DataFrame({"case_id": ["a", "a", "b"], "reviewer": ["r1", "r2", "r1"],
                       "priority": [5, 3, 2], "impact": [1, 1, 5]})
    rel = labels.relevance(df)
    assert rel["a"] == 4 and rel["b"] == 2


def test_relevance_legacy_columns_still_work():
    df = pd.DataFrame({"case_id": ["a"], "reviewer": ["r1"], "impact": [5], "breadth": [3], "urgency": [4]})
    assert labels.relevance(df)["a"] == 4
