"""Where our ranking and the reviewers disagree most, and where the two reviewers disagree with each other.

Run:    python -m tools.analysis.disagreements [--split heldout] [--view primary]
Writes: data/disagreements_<split>_<view>.csv
"""
from __future__ import annotations

import argparse

import pandas as pd
import yaml

from fim import cases as caselist, features, guard, labels, paths, score as scoring, signals

DIMS = ["priority", "impact", "exploitability", "exposure", "confidence"]


def table(split: str, view: str) -> pd.DataFrame:
    if split == "heldout":
        guard.require_frozen()
    cfg = yaml.safe_load((paths.configs() / "weights.yaml").read_text())
    cases = caselist.load()
    ids = cases.loc[cases.split == split, "case_id"]
    feats = pd.read_parquet(paths.data() / "features.parquet")
    votes = labels.net_votes(split) if view == "full" else None
    raw = features.wide(feats[feats.case_id.isin(ids)], votes)
    norm = scoring.normalize(raw, cfg["normalization"])
    s, contrib = scoring.score(norm, cfg["weights"], cfg["missing"], signals.VIEWS[view])

    ratings = labels.ratings(split)
    rel = labels.relevance(ratings)
    wide = ratings.pivot(index="case_id", columns="reviewer", values=DIMS)
    wide.columns = [f"{d}_{r}" for d, r in wide.columns]
    notes = ratings.pivot(index="case_id", columns="reviewer", values="notes").add_prefix("notes_")

    out = pd.DataFrame(index=rel.index)
    out["our_rank"] = s.reindex(rel.index).rank(ascending=False, method="min").astype(int)
    out["reviewer_rank"] = rel.rank(ascending=False, method="average")
    out["cvss_rank"] = raw["cvss"].reindex(rel.index).rank(ascending=False, method="average")
    out["gap"] = out.our_rank - out.reviewer_rank  # negative: we ranked it more urgent than reviewers did
    out["relevance"] = rel
    out["score"] = s.reindex(rel.index).round(3)
    top = contrib.reindex(rel.index)[signals.VIEWS[view]]
    out["main_driver"] = top.idxmax(axis=1).map(lambda m: signals.BY_NAME[m].label)
    for m in ("cvss", "downloads_30d", "prior_advisories", "commits_90d"):
        out[m] = raw[m].reindex(rel.index)
    meta = cases.set_index("case_id")[["package", "osv_id", "stratum"]]
    out = out.join(meta).join(wide).join(notes)
    out["reviewer_gap"] = (out.filter(like="priority_").max(axis=1) - out.filter(like="priority_").min(axis=1))
    return out.reindex(out.gap.abs().sort_values(ascending=False).index)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--split", default="heldout", choices=["dev", "heldout"])
    p.add_argument("--view", default="primary", choices=list(signals.VIEWS))
    p.add_argument("--top", type=int, default=8)
    a = p.parse_args()
    df = table(a.split, a.view)
    path = paths.data() / f"disagreements_{a.split}_{a.view}.csv"
    df.to_csv(path, index_label="case_id")
    print(f"{len(df)} cases -> {path}\n")
    cols = ["package", "our_rank", "reviewer_rank", "cvss_rank", "gap", "relevance", "main_driver", "cvss", "downloads_30d"]
    print(df[cols].head(a.top).to_string())
    for cid, r in df.head(a.top).iterrows():
        print(f"\n{cid} {r.package} (ours #{r.our_rank}, reviewers #{r.reviewer_rank:g})")
        for c in [c for c in df.columns if c.startswith("notes_")]:
            print(f"  {c[6:]}: {r[c]}")
    split_rev = df[df.reviewer_gap >= 2]
    print(f"\nreviewer gaps of 2+ on Priority: {', '.join(split_rev.index) or 'none'}")


if __name__ == "__main__":
    main()
