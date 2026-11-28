"""Tests for the Shapley shares in tools/analysis/attribution.py."""

import numpy as np
import pandas as pd

from tools.analysis import attribution, v2


def test_shapley_shares_add_up_to_the_gain_over_random():
    rng = np.random.default_rng(1)
    idx = [f"C{i:03}" for i in range(20)]
    rel = pd.Series(rng.integers(1, 6, 20).astype(float), index=idx)
    cols = ["cvss", "downloads_30d", "commits_90d", "days_since_release", "prior_advisories", "llm_priority", "llm_exposure"]
    raw = pd.DataFrame(rng.normal(size=(20, len(cols))), index=idx, columns=cols)
    s = attribution.shapley(v2.normalized(raw), rel)
    assert np.isclose(sum(s[p] for p in attribution.PARTS), s["full"] - s["random"])
