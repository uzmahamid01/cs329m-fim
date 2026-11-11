"""Normalize each measure to 0-1 (oriented so 1 = highest priority) and combine with group weights.

Two normalizations, chosen on development cases only:
  rank    rank-order each measure's values across cases (ties share the average rank), then
          rescale ranks to 0-1. The score is a weighted rank aggregation, robust to heavy-tailed
          counts like downloads. This follows Prof. Goju's suggestion to rank-order each signal.
  minmax  log1p for counts, then min-max to 0-1 (the original proposal).
Missing values either drop out with their weight redistributed over the case's available
measures ("redistribute") or take the median normalized value ("median").
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from fim import signals

METHODS = ("rank", "minmax")
MISSING = ("redistribute", "median")


def normalize(raw: pd.DataFrame, method: str = "rank") -> pd.DataFrame:
    if method not in METHODS:
        raise ValueError(f"normalization must be one of {METHODS}")
    out = pd.DataFrame(index=raw.index)
    for col in raw.columns:
        m = signals.BY_NAME[col]
        x = raw[col].astype(float)
        if method == "rank":
            r = x.rank(method="average")
            n = r.notna().sum()
            z = (r - 1) / (n - 1) if n > 1 else r * 0 + 0.5
        else:
            if m.is_count:
                x = np.log1p(x.clip(lower=0))
            lo, hi = x.min(), x.max()
            z = (x - lo) / (hi - lo) if hi > lo else x * 0 + 0.5
        out[col] = z if m.direction == signals.HIGHER else 1 - z
    return out


def measure_weights(group_weights: dict[str, float], allowed: list[str] | None = None) -> pd.Series:
    """Split each group's weight equally across its allowed measures; result sums to 1.
    A group with no allowed measures drops out and the rest renormalize."""
    unknown = set(group_weights) - set(signals.GROUPS)
    if unknown:
        raise ValueError(f"unknown signal groups in weights: {unknown}")
    allowed_set = set(allowed) if allowed is not None else {m.name for m in signals.MEASURES}
    w = {}
    for g, gw in group_weights.items():
        ms = [m for m in signals.measures_in(g) if m.name in allowed_set]
        for m in ms:
            w[m.name] = gw / len(ms)
    total = sum(w.values())
    if total <= 0:
        raise ValueError("no positive weight left on the allowed measures")
    return pd.Series(w) / total


def has_weight(group_weights: dict[str, float], allowed: list[str] | None = None) -> bool:
    try:
        measure_weights(group_weights, allowed)
        return True
    except ValueError:
        return False


def score(norm: pd.DataFrame, group_weights: dict[str, float], missing: str = "redistribute",
          allowed: list[str] | None = None) -> tuple[pd.Series, pd.DataFrame]:
    """Return (score per case, contribution per case and measure). Contributions sum to the score.
    `allowed` limits scoring to a view's measures (see signals.VIEWS)."""
    if missing not in MISSING:
        raise ValueError(f"missing must be one of {MISSING}")
    w = measure_weights(group_weights, allowed)
    x = norm[w.index]
    if missing == "median":
        x = x.fillna(x.median()).fillna(0.5)
        weights = pd.DataFrame(np.tile(w.values, (len(x), 1)), index=x.index, columns=w.index)
    else:
        avail = x.notna()
        weights = avail.mul(w, axis=1)
        weights = weights.div(weights.sum(axis=1).replace(0, np.nan), axis=0)
    contrib = (x.fillna(0) * weights.fillna(0)).reindex(columns=norm.columns, fill_value=0.0)
    return contrib.sum(axis=1).rename("score"), contrib


def rank(scores: pd.Series) -> list[str]:
    """Case IDs from highest to lowest score; ties broken by case_id so results are deterministic."""
    df = pd.DataFrame({"case_id": scores.index.astype(str), "s": scores.to_numpy(dtype=float)})
    return df.sort_values(["s", "case_id"], ascending=[False, True], na_position="last")["case_id"].tolist()
