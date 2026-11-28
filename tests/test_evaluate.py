"""Tests for the metrics: nDCG, tied scores, kappa and the bootstrap."""

import numpy as np
import pandas as pd
import pytest

from fim import evaluate


REL = pd.Series({"a": 5.0, "b": 3.0, "c": 1.0, "d": 4.0})


def test_ndcg_perfect_and_worst():
    assert evaluate.ndcg_at_k(["a", "d", "b", "c"], REL, k=4) == pytest.approx(1.0)
    worst = evaluate.ndcg_at_k(["c", "b", "d", "a"], REL, k=4)
    assert 0 < worst < 1


def test_ndcg_known_value():
    # gains (rel - 1): order b,a -> [2, 4]; ideal a,d -> [4, 3]
    dcg = 2 / np.log2(2) + 4 / np.log2(3)
    idcg = 4 / np.log2(2) + 3 / np.log2(3)
    assert evaluate.ndcg_at_k(["b", "a"], REL, k=2) == pytest.approx(dcg / idcg)


def test_high_in_top_k():
    assert evaluate.high_in_top_k(["a", "d", "b"], REL, threshold=4, k=2) == 2


def test_weighted_kappa_perfect_and_chance():
    a = pd.Series([1, 2, 3, 4, 5])
    assert evaluate.weighted_kappa(a, a) == pytest.approx(1.0)
    assert evaluate.weighted_kappa(a, a[::-1].reset_index(drop=True)) < 0


def test_reviewer_agreement_from_ratings():
    ratings = pd.DataFrame({
        "case_id": ["a", "a", "b", "b", "c", "c"],
        "reviewer": ["r1", "r2"] * 3,
        "impact": [5, 5, 2, 2, 3, 4], "breadth": [5, 5, 2, 2, 3, 4], "urgency": [5, 5, 2, 2, 3, 4],
    })
    assert 0.5 < evaluate.reviewer_agreement(ratings) <= 1


def test_bootstrap_identical_rankings_have_zero_difference():
    s = pd.Series({"a": 0.9, "b": 0.5, "c": 0.1, "d": 0.7}).rename_axis("case_id")
    d = evaluate.bootstrap_diff(s, s, REL, k=3, n=200)
    assert d["mean_diff"] == 0 and d["ci_low"] == 0 and d["ci_high"] == 0


def test_compare_reports_baselines_and_random_floor():
    good = pd.Series({"a": 0.9, "d": 0.7, "b": 0.5, "c": 0.1})
    bad = -good
    table = evaluate.compare({"combined": good, "bad": bad}, REL, k=3, n_boot=200)
    assert table.loc[table.ranking == "combined", "ndcg@3"].item() == pytest.approx(1.0)
    assert table.loc[table.ranking == "bad", "combined_minus_this"].item() > 0
    assert "random (expected)" in table.ranking.values


def test_ndcg_ties_equals_the_mean_over_every_tie_order():
    from itertools import permutations
    from fim import score as scoring
    rel = pd.Series([5, 1, 3, 2, 4], index=list("abcde"), dtype=float)
    s = pd.Series([2, 2, 2, 1, 0], index=list("abcde"), dtype=float)  # a, b, c tied on top
    vals = []
    for p in permutations("abc"):
        order = list(p) + ["d", "e"]
        vals.append(evaluate.ndcg_at_k(order, rel, k=2))
    assert evaluate.ndcg_ties(s, rel, k=2) == pytest.approx(np.mean(vals))
    no_ties = pd.Series([5, 4, 3, 2, 1], index=list("abcde"), dtype=float)
    assert evaluate.ndcg_ties(no_ties, rel, k=3) == pytest.approx(
        evaluate.ndcg_at_k(scoring.rank(no_ties.rename_axis("case_id")), rel, k=3))


def test_bootstrap_rejects_unknown_tie_rule():
    rel = pd.Series([3.0, 2.0], index=["a", "b"])
    with pytest.raises(ValueError):
        evaluate.bootstrap_diff(rel, rel, rel, ties="first")


def test_ndcg_ties_treats_float_noise_as_a_tie():
    rel = pd.Series([5, 1, 3], index=list("abc"), dtype=float)
    noisy = pd.Series([0.1 + 0.2, 0.3, 0.0], index=rel.index)  # 0.30000000000000004 vs 0.3
    exact = pd.Series([0.3, 0.3, 0.0], index=rel.index)
    assert evaluate.ndcg_ties(noisy, rel) == evaluate.ndcg_ties(exact, rel)
