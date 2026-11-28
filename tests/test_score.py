"""Tests for normalizing and scoring, the baselines and the signal names."""

import numpy as np
import pandas as pd
import pytest

from fim import baselines, signals
from fim import score as scoring


def raw_frame():
    cols = [m.name for m in signals.MEASURES]
    df = pd.DataFrame(
        {
            "cvss": [9.8, 5.0, 7.5],
            "downloads_30d": [1e7, 10, 1e4],
            "dependents": [5000, 1, 50],
            "commits_90d": [0, 100, 10],  # lower raises priority
            "days_since_release": [900, 3, 30],
            "scorecard": [2.0, 9.0, 5.0],  # lower raises priority
            "prior_advisories": [4, 0, 1],
            "net_votes": [3, -2, np.nan],
        },
        index=pd.Index(["A", "B", "C"], name="case_id"),
    )
    return df[cols]


@pytest.mark.parametrize("method", scoring.METHODS)
def test_normalize_orients_so_one_is_highest_priority(method):
    n = scoring.normalize(raw_frame(), method)
    assert n.loc["A"].dropna().eq(1).all(), "A is the riskiest case on every measure"
    assert n.loc["B"].dropna().eq(0).all()
    assert pd.isna(n.loc["C", "net_votes"])


def test_rank_normalization_is_robust_to_outliers():
    raw = raw_frame()
    raw.loc["A", "downloads_30d"] = 1e12
    assert scoring.normalize(raw, "rank")["downloads_30d"].tolist() == [1.0, 0.0, 0.5]


def test_rank_ties_share_average_rank():
    raw = raw_frame()
    raw["cvss"] = [7.0, 7.0, 9.0]
    assert scoring.normalize(raw, "rank")["cvss"].tolist() == [0.25, 0.25, 1.0]


def test_measure_weights_split_group_weight_and_sum_to_one():
    w = scoring.measure_weights({"severity": 1, "reach": 1})
    assert w["cvss"] == pytest.approx(0.5)
    assert w["downloads_30d"] == w["dependents"] == pytest.approx(0.25)
    assert w.sum() == pytest.approx(1)


def test_unknown_group_rejected():
    with pytest.raises(ValueError):
        scoring.measure_weights({"popularity": 1})


def test_redistribute_ignores_missing_and_contributions_sum_to_score():
    norm = scoring.normalize(raw_frame(), "rank")
    s, contrib = scoring.score(norm, {"severity": 1, "community_votes": 1})
    assert s["C"] == pytest.approx(norm.loc["C", "cvss"])  # votes missing -> severity carries all weight
    assert np.allclose(contrib.sum(axis=1), s)


def test_median_fill():
    norm = scoring.normalize(raw_frame(), "rank")
    s, _ = scoring.score(norm, {"community_votes": 1}, missing="median")
    assert s["C"] == pytest.approx(0.5)


def test_rank_breaks_ties_by_case_id():
    s = pd.Series([0.5, 0.9, 0.5], index=pd.Index(["Z", "Y", "A"], name="case_id"))
    assert scoring.rank(s) == ["Y", "A", "Z"]


def test_baselines_and_ablations():
    norm = scoring.normalize(raw_frame(), "rank")
    s, _ = scoring.score(norm, baselines.BASELINES["cvss_only"])
    assert s.equals(norm["cvss"].rename("score"))
    abl = baselines.ablations({g: 1 for g in signals.GROUPS})
    assert len(abl) == len(signals.GROUPS)
    assert "severity" not in abl["without_severity"]


def test_signal_names_are_nouns_with_separate_direction():
    for label in signals.GROUPS.values():
        assert not label.split()[0].lower() in {"higher", "more", "less", "weaker", "lower"}
    for m in signals.MEASURES:
        assert m.direction in (signals.HIGHER, signals.LOWER)
