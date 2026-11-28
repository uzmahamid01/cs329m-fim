"""Search 2,851 weightings of the signals for one that beats CVSS: tuned on development cases, nested, and
tuned on held-out cases (an overfit ceiling).

Run:    python -m tools.analysis.weights [--splits 500] [--llm]
Writes: data/weights_search.csv, data/weights_summary.csv (with --llm also data/weights_search_llm_<model>.csv)
"""

from __future__ import annotations

import argparse
import itertools

import numpy as np
import pandas as pd

from fim import cases as caselist, evaluate, features, guard, labels, paths
from tools.analysis import v2

K = v2.K
MEASURES = ["cvss", "downloads_30d", "commits_90d", "days_since_release", "prior_advisories"]
FROZEN = v2.FROZEN  # cvss 3, downloads 1, commits .5, days .5, prior 1
LEVELS = (0, 0.5, 1, 2, 3)


def grid(measures: list[str], levels=LEVELS) -> pd.DataFrame:
    """Every weighting with cvss or another measure on, proportional duplicates removed."""
    seen, rows = set(), []
    for w in itertools.product(levels, repeat=len(measures)):
        w = np.array(w, dtype=float)
        if not w.any():
            continue
        key = tuple(np.round(w / w.sum(), 6))
        if key not in seen:
            seen.add(key)
            rows.append(w)
    return pd.DataFrame(rows, columns=measures)


def all_scores(norm: pd.DataFrame, W: pd.DataFrame) -> np.ndarray:
    """cases x weightings matrix of scores; NaN where a case has no weighted measure."""
    x = norm[W.columns].to_numpy(dtype=float)
    have = ~np.isnan(x)
    num = np.nan_to_num(x) @ W.to_numpy().T
    den = have.astype(float) @ W.to_numpy().T
    with np.errstate(invalid="ignore", divide="ignore"):
        return np.where(den > 0, num / den, np.nan)


def ndcg_cols(S: np.ndarray, rel: pd.Series) -> np.ndarray:
    """Tie-averaged nDCG@K of every column of S (same result as evaluate.ndcg_ties, vectorized)."""
    g = np.clip(rel.to_numpy(dtype=float) - evaluate.MIN_GRADE, 0, None)
    n = len(g)
    disc = 1 / np.log2(np.arange(2, n + 2))
    disc[K:] = 0
    cum = np.concatenate([[0], np.cumsum(disc)])
    idcg = (np.sort(g)[::-1][:K] * disc[:K]).sum()
    out = np.empty(S.shape[1])
    for j in range(S.shape[1]):
        s = np.round(np.nan_to_num(S[:, j], nan=-np.inf), evaluate.TIE_DECIMALS)
        o = np.argsort(-s, kind="stable")
        ss, gg = s[o], g[o]
        start = np.flatnonzero(np.r_[True, ss[1:] != ss[:-1]])
        end = np.r_[start[1:], n]
        out[j] = (np.add.reduceat(gg, start) * (cum[end] - cum[start]) / (end - start)).sum() / idcg
    return out


def closeness(W: pd.DataFrame) -> np.ndarray:
    """L1 distance of each weighting's shares from the frozen shares (0 = same as frozen)."""
    f = pd.Series(FROZEN).reindex(W.columns).fillna(0).to_numpy()
    return np.abs(W.div(W.sum(axis=1), axis=0).to_numpy() - f / f.sum()).sum(axis=1)


def pick(nd: np.ndarray, near: np.ndarray) -> int:
    best = np.flatnonzero(np.isclose(nd, nd.max()))
    return int(best[np.argmin(near[best])])


def label(w: pd.Series) -> str:
    return ", ".join(f"{m} {v:g}" for m, v in w.items() if v) or "none"


def nested(raw: pd.DataFrame, rel: pd.Series, projects: pd.Series, W: pd.DataFrame, splits: int) -> dict:
    rng = np.random.default_rng(v2.SEED)
    uniq = projects.unique()
    near = closeness(W)
    cv = W.index[(W.drop(columns="cvss") == 0).all(axis=1)][0]
    fz = W.index[np.argmin(near)]
    d_tuned, d_frozen, picks = [], [], []
    while len(d_tuned) < splits:
        a = set(rng.permutation(uniq)[: len(uniq) // 2])
        tr = rel[projects.reindex(rel.index).isin(a)]
        te = rel[~rel.index.isin(tr.index)]
        if len(te) < K or len(tr) < K:
            continue
        j = pick(ndcg_cols(all_scores(v2.normalized(raw.loc[tr.index]), W), tr), near)
        test = ndcg_cols(all_scores(v2.normalized(raw.loc[te.index]), W.loc[[j, cv, fz]]), te)
        d_tuned.append(test[0] - test[1])
        d_frozen.append(test[2] - test[1])
        picks.append(j)
    d, f = np.array(d_tuned), np.array(d_frozen)
    top = pd.Series(picks).value_counts().head(3)
    return {"splits": len(d), "mean_diff": d.mean(), "ci_low": np.percentile(d, 2.5), "ci_high": np.percentile(d, 97.5),
            "share_better": (d > 0).mean(), "frozen_mean_diff": f.mean(),
            "cvss_weight_share": float(np.mean([W.loc[p, "cvss"] / W.loc[p].sum() for p in picks])),
            "common_picks": {label(W.loc[i]): round(c / len(d), 2) for i, c in top.items()}}


LLM_FILES = {"gpt-oss-120b high": ("oss", "llm_ratings_gpt-oss-120b_high.csv"), "Claude": ("claude", "llm_ratings.csv")}


def search(raw: pd.DataFrame, rel_dev, rel_ho, rel_all, projects, W: pd.DataFrame, splits: int, name: str,
           out: str = "weights_search.csv") -> list[dict]:
    near = closeness(W)
    nd_dev = ndcg_cols(all_scores(v2.normalized(raw.loc[rel_dev.index]), W), rel_dev)
    nd_ho = ndcg_cols(all_scores(v2.normalized(raw.loc[rel_ho.index]), W), rel_ho)
    cv = W.index[(W.drop(columns="cvss") == 0).all(axis=1)][0]
    fz = int(np.argmin(near))
    cv_ho = nd_ho[cv]
    table = W.assign(ndcg_dev=nd_dev, ndcg_heldout=nd_ho, distance_from_frozen=near)
    table.to_csv(paths.data() / out, index=False)

    dev_best = np.flatnonzero(np.isclose(nd_dev, nd_dev.max()))
    j = pick(nd_dev, near)
    h = int(np.argmax(nd_ho))
    ho_norm = v2.normalized(raw.loc[rel_ho.index])
    s = lambda i: pd.Series(all_scores(ho_norm, W.loc[[i]])[:, 0], index=rel_ho.index).rename_axis("case_id")
    b = evaluate.bootstrap_diff(s(j), s(cv), rel_ho, K, v2.BOOT, ties="average")
    n = nested(raw, rel_all, projects, W, splits)

    fz_name = "frozen weights" if near[fz] < 1e-9 else f"nearest grid point to frozen ({label(W.loc[fz])})"
    print(f"\n== {name}: {len(W)} weightings ==")
    print(f"  CVSS alone on held-out {cv_ho:.3f}; {fz_name} {nd_ho[fz]:.3f} ({nd_ho[fz] - cv_ho:+.3f})")
    print(f"  1. tuned on dev: {len(dev_best)} weightings tie for best on dev (nDCG {nd_dev.max():.3f}); "
          f"their held-out scores range {nd_ho[dev_best].min():.3f}-{nd_ho[dev_best].max():.3f} "
          f"(median {np.median(nd_ho[dev_best]):.3f})")
    print(f"     closest to frozen: {label(W.loc[j])} -> held-out {nd_ho[j]:.3f}, minus CVSS "
          f"{nd_ho[j] - cv_ho:+.3f} [{b['ci_low']:+.3f}, {b['ci_high']:+.3f}]")
    print(f"  2. nested ({n['splits']} project-disjoint half splits of all 40): tuned minus CVSS on the unseen half "
          f"{n['mean_diff']:+.3f} [{n['ci_low']:+.3f}, {n['ci_high']:+.3f}], better in {n['share_better']:.0%}; "
          f"frozen weights {n['frozen_mean_diff']:+.3f}")
    print(f"     tuning gives CVSS {n['cvss_weight_share']:.0%} of the weight on average; most picked: {n['common_picks']}")
    print(f"  3. tuned on held-out (ceiling, overfit): {label(W.loc[h])} -> {nd_ho[h]:.3f} ({nd_ho[h] - cv_ho:+.3f}); "
          f"{(nd_ho > cv_ho + 1e-9).mean():.0%} of all weightings beat CVSS on held-out")
    return [
        {"family": name, "estimate": "cvss_only", "weights": "cvss 1", "heldout_ndcg": cv_ho},
        {"family": name, "estimate": "frozen" if near[fz] < 1e-9 else "nearest to frozen", "weights": label(W.loc[fz]), "heldout_ndcg": nd_ho[fz],
         "minus_cvss": nd_ho[fz] - cv_ho, "nested_mean_diff": n["frozen_mean_diff"]},
        {"family": name, "estimate": "1. tuned on dev", "weights": label(W.loc[j]), "dev_ndcg": nd_dev[j],
         "heldout_ndcg": nd_ho[j], "minus_cvss": nd_ho[j] - cv_ho, "ci_low": b["ci_low"], "ci_high": b["ci_high"],
         "dev_ties": len(dev_best), "heldout_min_over_dev_ties": nd_ho[dev_best].min(),
         "heldout_max_over_dev_ties": nd_ho[dev_best].max()},
        {"family": name, "estimate": "2. nested", "nested_mean_diff": n["mean_diff"], "ci_low": n["ci_low"],
         "ci_high": n["ci_high"], "share_better": n["share_better"], "splits": n["splits"]},
        {"family": name, "estimate": "3. tuned on held-out (overfit)", "weights": label(W.loc[h]),
         "heldout_ndcg": nd_ho[h], "minus_cvss": nd_ho[h] - cv_ho},
    ]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--splits", type=int, default=500)
    p.add_argument("--llm", action="store_true", help="also search with an LLM's exposure rating as a measure")
    a = p.parse_args()
    guard.require_frozen()
    raw = features.wide(pd.read_parquet(paths.data() / "features.parquet"))[MEASURES]
    rel_dev, rel_ho = labels.relevance(labels.ratings("dev")), labels.relevance(labels.ratings("heldout"))
    rel_all = pd.concat([rel_dev, rel_ho])
    projects = caselist.load().set_index("case_id")["project"]

    rows = search(raw, rel_dev, rel_ho, rel_all, projects, grid(MEASURES), a.splits, "primary measures")
    if a.llm:
        for label, (tag, f) in LLM_FILES.items():
            if not (paths.data() / f).exists():
                continue
            ex = pd.read_csv(paths.data() / f).dropna(subset=["exposure"]).groupby("case_id")["exposure"].mean()
            rows += search(raw.join(ex.rename("llm_exposure")), rel_dev, rel_ho, rel_all, projects,
                           grid(MEASURES + ["llm_exposure"], (0, 1, 2, 3)), a.splits,
                           f"primary measures + {label} LLM exposure", f"weights_search_llm_{tag}.csv")
    pd.DataFrame(rows).to_csv(paths.data() / "weights_summary.csv", index=False)
    print(f"\n-> {paths.data()}/weights_search*.csv, weights_summary.csv")


if __name__ == "__main__":
    main()
