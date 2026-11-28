"""Rank the cases with our score plus an LLM's Priority and Exposure ratings, for each model.

Run:    python -m tools.analysis.llm_combos
Writes: data/llm_combos.csv
"""

from __future__ import annotations

import pandas as pd

from fim import evaluate, features, guard, labels, paths
from tools.analysis import v2

K = v2.K
# Open-weight models first; Claude Opus 5.5 is the closed comparison. Each run is included once its file exists.
MODELS = {"gpt-oss-120b, high effort, 5 runs (open-weight)": "llm_ratings_gpt-oss-120b_high.csv",
          "gpt-oss-120b, medium effort, 3 runs (open-weight)": "llm_ratings_gpt-oss-120b.csv",
          "Claude Opus 5.5 (closed, comparison)": "llm_ratings.csv"}
# the follow-up models fixed before running (docs/REPORT.md, Section 10)
FOLLOW_UP = {"DeepSeek-V4-Pro-0813 (open-weight)": "llm_ratings_deepseek-v4-pro-0813.csv",
             "GLM-5.3 (open-weight)": "llm_ratings_glm-5.3.csv"}
F = v2.FROZEN
RANKINGS = {
    "cvss_only": {"cvss": 1},
    "llm priority only": {"llm_priority": 1},
    "cvss + exposure": {"cvss": 1, "llm_exposure": 1},
    "ours + exposure (pre-registered)": {**F, "llm_exposure": 3},
    "ours + priority + exposure": {**F, "llm_priority": 3, "llm_exposure": 3},
    "  same, LLM weights halved": {**F, "llm_priority": 1.5, "llm_exposure": 1.5},
    "  same, LLM weights doubled": {**F, "llm_priority": 6, "llm_exposure": 6},
    "cvss + priority + exposure": {"cvss": 1, "llm_priority": 1, "llm_exposure": 1},
}


def llm_means(file: str) -> pd.DataFrame:
    r = pd.read_csv(paths.data() / file).dropna(subset=["priority"])
    return r.groupby("case_id")[["priority", "exposure"]].mean().add_prefix("llm_")


def main() -> None:
    guard.require_frozen()
    base = features.wide(pd.read_parquet(paths.data() / "features.parquet"))[
        ["cvss", "downloads_30d", "commits_90d", "days_since_release", "prior_advisories"]]
    r_dev, r_ho = labels.ratings("dev"), labels.ratings("heldout")
    rels = {"held-out 26": labels.relevance(r_ho),
            "all 40": pd.concat([labels.relevance(r_dev), labels.relevance(r_ho)])}
    rev_exposure = pd.concat([r_dev, r_ho]).groupby("case_id")["exposure"].mean()
    sp = lambda a, b: a.rank().corr(b.rank())

    rows = []
    models = {k: f for k, f in {**MODELS, **FOLLOW_UP}.items() if (paths.data() / f).exists()}
    for model, file in models.items():
        raw = base.join(llm_means(file))
        print(f"\n== {model} ==")
        for split, rel in rels.items():
            e = raw.llm_exposure.reindex(rel.index)
            print(f"  {split}: exposure Spearman with reviewers' exposure {sp(e, rev_exposure[rel.index]):+.2f}, "
                  f"with Priority {sp(e, rel):+.2f} (CVSS with Priority {sp(raw.cvss[rel.index], rel):+.2f})")
        for split, rel in rels.items():
            norm = v2.normalized(raw.loc[rel.index])
            s = {k: v2.combine(norm, w).reindex(rel.index).rename_axis("case_id") for k, w in RANKINGS.items()}
            cv = v2.nd(s["cvss_only"], rel)
            print(f"  {split}:")
            for k, x in s.items():
                row = {"model": model, "cases": split, "ranking": k.strip(), "ndcg@10": v2.nd(x, rel)}
                line = f"    {k:34} {row['ndcg@10']:.3f}"
                if k != "cvss_only":
                    b = evaluate.bootstrap_diff(x, s["cvss_only"], rel, K, v2.BOOT, ties="average")
                    row.update({"minus_cvss": row["ndcg@10"] - cv, "ci_low": b["ci_low"], "ci_high": b["ci_high"],
                                "p_better": b["p_better"]})
                    line += f"   {row['minus_cvss']:+.3f} [{b['ci_low']:+.3f}, {b['ci_high']:+.3f}]"
                print(line)
                rows.append(row)
    pd.DataFrame(rows).to_csv(paths.data() / "llm_combos.csv", index=False)
    print(f"\n-> {paths.data() / 'llm_combos.csv'}")


if __name__ == "__main__":
    main()
