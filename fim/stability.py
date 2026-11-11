"""Ranking stability: how much does each case's rank depend on the exact weights?

Each run multiplies every group weight by an independent factor drawn uniformly from
[1 - r, 1 + r], rescores and reranks. Per case we report how often it lands in the top k and the
spread of its rank. A case that is in the top k in some runs but not others is flagged "unstable":
the system cannot confidently say whether it belongs at the top.

Uses no labels, so it can run on any split at any time. The range `r` and the flag bounds live in
configs/weights.yaml and are frozen with the weights, before held-out ratings are opened.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from fim import score as scoring


def perturb(weights: dict[str, float], r: float, rng: np.random.Generator) -> dict[str, float]:
    return {g: w * rng.uniform(1 - r, 1 + r) for g, w in weights.items() if w > 0}


def analyze(norm: pd.DataFrame, weights: dict[str, float], *, missing: str = "redistribute",
            allowed: list[str] | None = None, r: float = 0.25, samples: int = 1000, k: int = 10,
            unstable_band: tuple[float, float] = (0.2, 0.8), seed: int = 0) -> pd.DataFrame:
    """One row per case: base rank, share of runs in the top k, 5th-95th percentile rank, and a flag."""
    rng = np.random.default_rng(seed)
    base = scoring.rank(scoring.score(norm, weights, missing, allowed)[0])
    ids = list(norm.index)
    ranks = np.empty((samples, len(ids)), dtype=int)
    pos = {c: i for i, c in enumerate(ids)}
    for s in range(samples):
        order = scoring.rank(scoring.score(norm, perturb(weights, r, rng), missing, allowed)[0])
        for rnk, c in enumerate(order, 1):
            ranks[s, pos[c]] = rnk
    lo, hi = unstable_band
    top = (ranks <= k).mean(axis=0)
    out = pd.DataFrame({
        "base_rank": [base.index(c) + 1 for c in ids],
        f"top{k}_share": top,
        "rank_p05": np.percentile(ranks, 5, axis=0).astype(int),
        "rank_p95": np.percentile(ranks, 95, axis=0).astype(int),
    }, index=pd.Index(ids, name="case_id"))
    out["unstable"] = (out[f"top{k}_share"] >= lo) & (out[f"top{k}_share"] <= hi)
    return out.sort_values("base_rank")


def summary(table: pd.DataFrame, k: int = 10) -> dict:
    """Headline numbers: how many base top-k cases stay in the top k in at least 90% of runs."""
    base_top = table[table.base_rank <= k]
    return {
        "unstable_cases": int(table.unstable.sum()),
        f"base_top{k}_robust": int((base_top[f"top{k}_share"] >= 0.9).sum()),
        "mean_rank_spread": float((table.rank_p95 - table.rank_p05).mean()),
    }
