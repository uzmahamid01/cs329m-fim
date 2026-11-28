"""Evaluation metrics: nDCG@k, high-priority cases in the top k, reviewer agreement (kappa) and paired
bootstrap intervals.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from fim import labels
from fim import score as scoring

MIN_GRADE = 1.0  # ratings are 1-5; gain = relevance - 1, so the lowest grade adds nothing
TIE_DECIMALS = 12  # ndcg_ties: scores equal to this precision are tied (float noise is ~1e-16)


def ndcg_at_k(order: list[str], rel: pd.Series, k: int = 10) -> float:
    """nDCG@k with linear gain (relevance - 1). `order` lists case IDs best first; unrated cases gain 0."""
    gains = np.array([max(rel.get(c, MIN_GRADE) - MIN_GRADE, 0.0) for c in order[:k]])
    disc = 1 / np.log2(np.arange(2, len(gains) + 2))
    ideal = np.sort(np.clip(rel.values - MIN_GRADE, 0, None))[::-1][:k]
    idcg = float((ideal * disc[: len(ideal)]).sum()) if len(ideal) else 0.0
    return float((gains * disc).sum() / idcg) if idcg > 0 else 0.0


def ndcg_ties(scores: pd.Series, rel: pd.Series, k: int = 10) -> float:
    """nDCG@k averaged over every way of ordering tied scores (exact, no sampling).

    `ndcg_at_k` on `score.rank` breaks ties by case ID, so a ranking with many equal scores (CVSS has
    several 9.8s and 7.5s) gets a value that depends on how cases happen to be numbered. Here each
    member of a tied group gets the mean discount of the positions the group spans, which is the
    expected DCG over random tie orders (McSherry & Najork, 2008). Missing scores form one tied
    group at the bottom. Without ties this equals `ndcg_at_k`. Scores are rounded to 12 decimals
    first: two cases with the same inputs can get weighted means that differ by float noise (~1e-16)
    when their measures are summed in a different order, and they must count as tied."""
    s = scores.reindex(rel.index).astype(float).round(TIE_DECIMALS)
    gains = np.clip(rel.to_numpy(dtype=float) - MIN_GRADE, 0, None)
    disc = 1 / np.log2(np.arange(2, len(s) + 2))
    disc[k:] = 0.0
    key = s.fillna(-np.inf).to_numpy()
    dcg, pos = 0.0, 0
    for val in sorted(set(key), reverse=True):
        members = key == val
        m = int(members.sum())
        dcg += gains[members].sum() * disc[pos:pos + m].mean()
        pos += m
    ideal = np.sort(gains)[::-1][:k]
    idcg = float((ideal * disc[: len(ideal)]).sum())
    return float(dcg / idcg) if idcg > 0 else 0.0


def high_in_top_k(order: list[str], rel: pd.Series, threshold: float, k: int = 10) -> int:
    return int(sum(rel.get(c, 0) >= threshold for c in order[:k]))


def weighted_kappa(a: pd.Series, b: pd.Series, grades=range(1, 6)) -> float:
    """Quadratic-weighted Cohen's kappa between two reviewers' integer grades."""
    grades = list(grades)
    idx = {g: i for i, g in enumerate(grades)}
    n = len(grades)
    obs = np.zeros((n, n))
    for x, y in zip(a, b):
        obs[idx[int(x)], idx[int(y)]] += 1
    if obs.sum() == 0:
        return float("nan")
    obs /= obs.sum()
    exp = np.outer(obs.sum(axis=1), obs.sum(axis=0))
    w = np.array([[(i - j) ** 2 for j in range(n)] for i in range(n)]) / (n - 1) ** 2
    denom = (w * exp).sum()
    return float(1 - (w * obs).sum() / denom) if denom > 0 else 1.0


def reviewer_agreement(ratings_df: pd.DataFrame) -> float:
    """Kappa between the first two reviewers on each reviewer's rounded combined grade."""
    df = ratings_df.assign(grade=labels.reviewer_grades(ratings_df).round().astype(int))
    piv = df.pivot_table(index="case_id", columns="reviewer", values="grade", aggfunc="first").dropna()
    if piv.shape[1] < 2:
        return float("nan")
    return weighted_kappa(piv.iloc[:, 0], piv.iloc[:, 1])


def random_ndcg(rel: pd.Series, k: int = 10, n: int = 2000, seed: int = 0) -> float:
    rng = np.random.default_rng(seed)
    ids = rel.index.to_numpy()
    return float(np.mean([ndcg_at_k(list(rng.permutation(ids)), rel, k) for _ in range(n)]))


def bootstrap_diff(a: pd.Series, b: pd.Series, rel: pd.Series, k: int = 10, n: int = 2000, seed: int = 0,
                   ties: str = "id") -> dict:
    """Paired bootstrap of nDCG@k(a) - nDCG@k(b), resampling cases with replacement.
    Resampled duplicates get suffixed IDs so each draw is ranked as its own item.
    ties="id" breaks ties by ID (the pre-registered metric); ties="average" uses `ndcg_ties`."""
    if ties not in ("id", "average"):
        raise ValueError("ties must be 'id' or 'average'")
    metric = (lambda s, r: ndcg_ties(s, r, k)) if ties == "average" else (lambda s, r: ndcg_at_k(scoring.rank(s), r, k))
    rng = np.random.default_rng(seed)
    ids = rel.index.to_numpy()
    diffs = []
    for _ in range(n):
        draw = rng.choice(ids, size=len(ids), replace=True)
        new = [f"{c}#{i}" for i, c in enumerate(draw)]
        r = pd.Series(rel.loc[draw].values, index=new)
        sa = pd.Series(a.loc[draw].values, index=pd.Index(new, name="case_id"))
        sb = pd.Series(b.loc[draw].values, index=pd.Index(new, name="case_id"))
        diffs.append(metric(sa, r) - metric(sb, r))
    diffs = np.array(diffs)
    return {"mean_diff": float(diffs.mean()), "ci_low": float(np.percentile(diffs, 2.5)),
            "ci_high": float(np.percentile(diffs, 97.5)), "p_better": float((diffs > 0).mean())}


def compare(rankings: dict[str, pd.Series], rel: pd.Series, *, reference: str = "combined",
            threshold: float = 4.0, k: int = 10, n_boot: int = 2000) -> pd.DataFrame:
    """One row per ranking: nDCG@k, high-priority in top k, and the paired difference vs `reference`."""
    rel = rel.dropna()
    rows = []
    for name, s in rankings.items():
        s = s.reindex(rel.index)
        order = scoring.rank(s.rename_axis("case_id"))
        row = {"ranking": name, f"ndcg@{k}": ndcg_at_k(order, rel, k), f"high_in_top{k}": high_in_top_k(order, rel, threshold, k)}
        if name != reference and reference in rankings:
            d = bootstrap_diff(rankings[reference].reindex(rel.index), s, rel, k, n_boot)
            row.update({f"{reference}_minus_this": d["mean_diff"], "ci_low": d["ci_low"], "ci_high": d["ci_high"], "p_better": d["p_better"]})
        rows.append(row)
    rows.append({"ranking": "random (expected)", f"ndcg@{k}": random_ndcg(rel, k)})
    return pd.DataFrame(rows)
