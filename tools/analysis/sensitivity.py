"""Check how much the held-out results depend on tied scores and on any single case.

Run:    python -m tools.analysis.sensitivity
Writes: data/sensitivity_heldout.csv
"""

from __future__ import annotations

import pandas as pd
import yaml

from fim import baselines, evaluate, features, guard, labels, paths, signals
from fim import score as scoring
from tools.analysis import v2

K, BOOT = v2.K, v2.BOOT
PRIMARY = signals.VIEWS["primary"]
# label -> (column tag, ratings file); rows for a model appear only when its file exists
LLM_FILES = {"gpt-oss-120b high": ("oss", "llm_ratings_gpt-oss-120b_high.csv"),
             "Claude": ("claude", "llm_ratings.csv")}


def rankings() -> dict[str, dict[str, float]]:
    """Every held-out ranking as measure-level weights: the frozen score, its baselines and ablations,
    and (when the LLM ratings exist) the exploratory LLM rankings."""
    cfg = yaml.safe_load((paths.configs() / "weights.yaml").read_text())
    groups = {"combined (frozen)": cfg["weights"], **baselines.baselines(PRIMARY),
              **baselines.ablations(cfg["weights"], PRIMARY)}
    out = {name: scoring.measure_weights(w, PRIMARY).to_dict() for name, w in groups.items()}
    from tools.analysis import llm
    for label, (tag, f) in LLM_FILES.items():
        if (paths.data() / f).exists():
            out.update({f"{k} ({label})": {(f"{m}_{tag}" if m.startswith("llm_") else m): x for m, x in w.items()}
                        for k, w in llm.RANKINGS.items() if k.startswith(("llm", "cvss +", "ours +"))})
    return out


def raw_matrix() -> pd.DataFrame:
    raw = features.wide(pd.read_parquet(paths.data() / "features.parquet"))[PRIMARY]
    for tag, f in LLM_FILES.values():
        if (paths.data() / f).exists():
            r = pd.read_csv(paths.data() / f).dropna(subset=["priority"]).groupby("case_id")[["priority", "exposure"]].mean()
            raw = raw.join(r.add_prefix("llm_").add_suffix(f"_{tag}"))
    return raw


def scores(raw: pd.DataFrame, rel: pd.Series, weights: dict) -> pd.Series:
    return v2.combine(v2.normalized(raw.loc[rel.index]), weights).reindex(rel.index).rename_axis("case_id")


def main() -> None:
    guard.require_frozen()
    rel = labels.relevance(labels.ratings("heldout"))
    raw = raw_matrix()
    ranks = rankings()
    full = {k: scores(raw, rel, w) for k, w in ranks.items()}

    # drop-one: re-rank among the remaining 25 each time
    loo = {k: {} for k in ranks}
    for cid in rel.index:
        r = rel.drop(cid)
        cv = v2.nd(scores(raw, r, ranks["cvss_only"]), r)
        for k, w in ranks.items():
            loo[k][cid] = v2.nd(scores(raw, r, w), r) - cv

    rows = []
    for k, s in full.items():
        row = {"ranking": k, "ndcg@10_by_id": v2.nd(s, rel, ties=False), "ndcg@10_ties": v2.nd(s, rel),
               "tied_cases": int(s.duplicated(keep=False).sum())}
        if k != "cvss_only":
            b = evaluate.bootstrap_diff(s, full["cvss_only"], rel, K, BOOT, ties="average")
            d = pd.Series(loo[k])
            row.update({"minus_cvss_ties": row["ndcg@10_ties"] - v2.nd(full["cvss_only"], rel),
                        "ci_low": b["ci_low"], "ci_high": b["ci_high"], "p_better": b["p_better"],
                        "drop_one_min": d.min(), "drop_one_max": d.max(),
                        "sign_flips": int(((d > 0) != (row["ndcg@10_ties"] - v2.nd(full["cvss_only"], rel) > 0)).sum()),
                        "most_influential": (d - d.median()).abs().idxmax()})
        rows.append(row)
    out = pd.DataFrame(rows)
    out.to_csv(paths.data() / "sensitivity_heldout.csv", index=False)

    top = rel.sort_values(ascending=False)
    print(f"held-out relevance: {rel.value_counts().sort_index().to_dict()}; top cases {top.head(2).to_dict()}")
    print(f"random (expected): {evaluate.random_ndcg(rel, K):.3f}\n")
    with pd.option_context("display.width", 200, "display.max_columns", 20):
        print(out.to_string(index=False, float_format="%.3f", na_rep=""))
    print(f"\n-> {paths.data() / 'sensitivity_heldout.csv'}")


if __name__ == "__main__":
    main()
