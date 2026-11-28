"""How much of "our score + LLM" comes from CVSS, from our package signals and from the LLM (Shapley shares).

Run:    python -m tools.analysis.attribution
Writes: data/attribution.csv
"""

from __future__ import annotations

from itertools import combinations
from math import factorial

import numpy as np
import pandas as pd

from fim import features, guard, labels, paths
from tools.analysis import llm_combos, v2

PARTS = {
    "CVSS": {"cvss": 3},
    "package signals": {"downloads_30d": 1, "commits_90d": .5, "days_since_release": .5, "prior_advisories": 1},
    "LLM": {"llm_priority": 3, "llm_exposure": 3},
}
BOOT = 2000


def value(norm: pd.DataFrame, rel: pd.Series, members: tuple[str, ...]) -> float:
    if not members:  # a random order: every case tied
        return v2.nd(pd.Series(0.0, index=rel.index), rel)
    w = {k: x for m in members for k, x in PARTS[m].items()}
    return v2.nd(v2.combine(norm, w), rel)


def shapley(norm: pd.DataFrame, rel: pd.Series) -> dict[str, float]:
    names = list(PARTS)
    n = len(names)
    v = {c: value(norm, rel, c) for r in range(n + 1) for c in combinations(names, r)}
    out = {}
    for p in names:
        others = [x for x in names if x != p]
        out[p] = sum(factorial(len(s)) * factorial(n - len(s) - 1) / factorial(n)
                     * (v[tuple(x for x in names if x in s or x == p)] - v[s])
                     for r in range(n) for s in combinations(others, r))
    out["random"], out["full"] = v[()], v[tuple(names)]
    return out


def main() -> None:
    guard.require_frozen()
    base = features.wide(pd.read_parquet(paths.data() / "features.parquet"))[
        ["cvss", "downloads_30d", "commits_90d", "days_since_release", "prior_advisories"]]
    r_dev, r_ho = labels.ratings("dev"), labels.ratings("heldout")
    rels = {"held-out 26": labels.relevance(r_ho),
            "all 40": pd.concat([labels.relevance(r_dev), labels.relevance(r_ho)])}
    models = {k: f for k, f in {**llm_combos.MODELS, **llm_combos.FOLLOW_UP}.items() if (paths.data() / f).exists()}
    rng = np.random.default_rng(v2.SEED)
    rows = []
    for model, file in models.items():
        raw = base.join(llm_combos.llm_means(file))
        for split, rel in rels.items():
            s = shapley(v2.normalized(raw.loc[rel.index]), rel)
            gain = s["full"] - s["random"]
            boot = []
            for _ in range(BOOT):  # resample cases, re-rank within the resample, recompute the shares
                idx = rng.choice(len(rel), len(rel))
                r = pd.Series(rel.to_numpy()[idx], index=[f"{c}#{i}" for i, c in enumerate(rel.index[idx])])
                x = raw.loc[rel.index[idx]].set_axis(r.index)
                b = shapley(v2.normalized(x), r)
                g = b["full"] - b["random"]
                boot.append({p: b[p] / g if g > 0 else np.nan for p in PARTS})
            boot = pd.DataFrame(boot)
            print(f"\n== {model}, {split}: full method {s['full']:.3f}, random {s['random']:.3f}, gain {gain:+.3f} ==")
            for p in PARTS:
                lo, hi = np.nanpercentile(boot[p], [2.5, 97.5])
                print(f"  {p:16} {s[p]:+.3f} nDCG = {s[p] / gain:6.0%} of the gain  [{lo:.0%}, {hi:.0%}]")
                rows.append({"model": model, "cases": split, "part": p, "shapley_ndcg": s[p], "share": s[p] / gain,
                             "share_ci_low": lo, "share_ci_high": hi, "full_ndcg": s["full"], "random_ndcg": s["random"]})
    pd.DataFrame(rows).to_csv(paths.data() / "attribution.csv", index=False)
    print(f"\n-> {paths.data() / 'attribution.csv'}")


if __name__ == "__main__":
    main()
