"""Tests for the weight search."""

import numpy as np
import pandas as pd

from fim import evaluate
from tools.analysis import weights


def test_grid_drops_proportional_duplicates_and_the_all_zero_row():
    W = weights.grid(["a", "b"], (0, 1, 2))
    shares = W.div(W.sum(axis=1), axis=0).round(6)
    assert not shares.duplicated().any() and (W.sum(axis=1) > 0).all()
    assert len(W) == 5  # (0,1) (1,0) (1,1) (1,2) (2,1)


def test_vectorized_ndcg_matches_the_reference_including_ties():
    rng = np.random.default_rng(0)
    rel = pd.Series(rng.integers(1, 6, 20).astype(float), index=[f"C{i:03}" for i in range(20)])
    S = rng.integers(0, 5, (20, 30)).astype(float)  # many ties
    S[3, 0] = np.nan
    fast = weights.ndcg_cols(S, rel)
    slow = [evaluate.ndcg_ties(pd.Series(S[:, j], index=rel.index), rel, 10) for j in range(S.shape[1])]
    assert np.allclose(fast, slow)


def test_missing_weight_is_shared_among_the_case_s_other_measures():
    norm = pd.DataFrame({"a": [1.0, np.nan], "b": [0.0, 0.5]})
    s = weights.all_scores(norm, pd.DataFrame([[3.0, 1.0]], columns=["a", "b"]))
    assert np.allclose(s[:, 0], [0.75, 0.5])
