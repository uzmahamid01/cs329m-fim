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
