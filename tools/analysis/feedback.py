"""Four checks asked for in the proposal feedback: a worked example, a case with missing data, the
maintainer-activity weight, and project size.

Run:    python -m tools.analysis.feedback [--case C018] [--missing GHSA-248v-346w-9cwc]
Writes: data/feedback_worked_example.csv, data/feedback_maintenance_sweep.csv, data/feedback_project_size.csv
"""

from __future__ import annotations

import argparse

import numpy as np
import pandas as pd
import yaml

from fim import cases as caselist, evaluate, features, guard, labels, paths, signals
from fim import score as scoring

PRIMARY = signals.VIEWS["primary"]
K = 10
SEED = 0


def cfg() -> dict:
    return yaml.safe_load((paths.configs() / "weights.yaml").read_text())


def split_raw(split: str) -> pd.DataFrame:
    c = caselist.load()
    ids = c.loc[c.split == split, "case_id"]
    feats = pd.read_parquet(paths.data() / "features.parquet")
    return features.wide(feats[feats.case_id.isin(ids)])[PRIMARY]


def positions(s: pd.Series) -> pd.Series:
    """1 = most urgent, ties share the average position."""
    return s.rank(ascending=False, method="average")


# ---------- 1. worked example ----------

def worked_example(case: str) -> pd.DataFrame:
    c = cfg()
    raw = split_raw("heldout")
    norm = scoring.normalize(raw, c["normalization"])
    w = scoring.measure_weights(c["weights"], PRIMARY)
    s, contrib = scoring.score(norm, c["weights"], c["missing"], PRIMARY)
    rel = labels.relevance(labels.ratings("heldout"))
    rows = []
    for m in PRIMARY:
        meas = signals.BY_NAME[m]
        rows.append({"measure": meas.label, "group": signals.GROUPS[meas.group], "raw": raw.loc[case, m],
                     "rank_among_26": int(raw[m].rank(ascending=meas.direction == signals.LOWER, method="min")[case]),
                     "direction": signals.direction_text(meas), "normalized_0_1": norm.loc[case, m],
                     "weight": w[m], "contribution": contrib.loc[case, m]})
    out = pd.DataFrame(rows)
    pos, cv, rv = positions(s)[case], positions(raw["cvss"])[case], positions(rel)[case]
    print(f"\n== 1. worked example: {case} ({caselist.load().set_index('case_id').loc[case, 'package']}), held-out ==")
    print(out.to_string(index=False, float_format=lambda x: f"{x:,.3f}"))
    print(f"score = sum of contributions = {s[case]:.3f}  ->  position {pos:g} of 26 "
          f"(CVSS alone: {cv:g}; reviewers: {rv:g}, relevance {rel[case]:.1f})")
    top = positions(s).sort_values().head(3)
    print("top 3 by the combined score: " + ", ".join(f"{i} ({s[i]:.3f})" for i in top.index))
    return out.assign(case=case, score=s[case], position=pos, cvss_position=cv, reviewer_position=rv)


# ---------- 2. missing data ----------

def missing_example(osv_id: str) -> None:
    from fim import demo
    d = demo.rank_inputs([osv_id], use_llm=False)
    if not d["results"]:
        print(f"\n== 2. missing data: could not look up {osv_id}: {d['errors']}")
        return
    r = d["results"][0]
    c = cfg()
    ref = demo.reference().copy()
    today = demo._reference_downloads(demo._today())
    if today is not None:
        ref["downloads_30d"] = today.reindex(ref.index)
    raw = pd.DataFrame([{x["measure"]: x["raw"] for x in r["signals"]}], index=[r["id"]]).reindex(
        columns=[m.name for m in signals.MEASURES]).astype(float)
    norm = demo.ruler(raw, ref)
    ref_s, _ = scoring.score(demo.ruler(ref, ref), c["weights"], c["missing"], PRIMARY)
    missing = [m for m in PRIMARY if pd.isna(norm.loc[r["id"], m])]
    w = scoring.measure_weights(c["weights"], PRIMARY)
    avail = [m for m in PRIMARY if m not in missing]
    print(f"\n== 2. missing data: {r['id']} ({r['package']}) - {r['summary'][:80]} ==")
    print(f"missing: {missing}. Their weight ({w[missing].sum():.3f} of 1) is shared among the "
          f"available measures in proportion to their own weights:")
    for m in avail:
        print(f"  {m:20} weight {w[m]:.3f} -> {w[m] / w[avail].sum():.3f}   percentile {norm.loc[r['id'], m]:.2f}")

    def place(fill: float | None) -> tuple[float, int]:
        x = norm.copy()
        if fill is not None:
            x.loc[r["id"], missing] = fill
        s, _ = scoring.score(x, c["weights"], c["missing"], PRIMARY)
        return float(s.iloc[0]), int((ref_s > s.iloc[0]).sum()) + 1
    for label, fill in [("as reported (redistributed)", None), ("if the missing value were the lowest", 0.0),
                        ("if the missing value were the highest", 1.0)]:
        sc, pos = place(fill)
        print(f"  {label:40} score {sc:.3f} -> would sit #{pos} of {len(ref_s)} study cases")


# ---------- 3. maintenance-activity sweep ----------

def maintenance_sweep() -> pd.DataFrame:
    c = cfg()
    rows = []
    for split in ["dev", "heldout"]:
        raw = split_raw(split)
        rel = labels.relevance(labels.ratings(split))
        norm = scoring.normalize(raw, c["normalization"])
        flipped = norm.copy()
        for m in ("commits_90d", "days_since_release"):
            flipped[m] = 1 - flipped[m]
        cv = evaluate.ndcg_ties(raw["cvss"].reindex(rel.index), rel, K)
        for direction, n in [("less activity = more urgent (frozen)", norm), ("more activity = more urgent", flipped)]:
            for wm in [0, 0.25, 0.5, 1, 1.5, 2, 3]:
                w = {**c["weights"], "maintainer_activity": wm}
                s, _ = scoring.score(n, w, c["missing"], PRIMARY)
                s = s.reindex(rel.index)
                rows.append({"split": split, "direction": direction, "weight": wm,
                             "ndcg@10": evaluate.ndcg_ties(s, rel, K), "minus_cvss": evaluate.ndcg_ties(s, rel, K) - cv,
                             "spearman": s.rank().corr(rel.rank())})
    out = pd.DataFrame(rows)
    print("\n== 3. maintainer-activity weight sweep (other weights frozen; ties averaged) ==")
    for (split, direction), g in out.groupby(["split", "direction"], sort=False):
        print(f"  {split:8} {direction:38} " + "  ".join(f"w={r.weight:g}: {r['ndcg@10']:.3f}" for _, r in g.iterrows()))
    for split in ["dev", "heldout"]:
        raw = split_raw(split)
        rel = labels.relevance(labels.ratings(split))
        z = scoring.normalize(raw, "rank").reindex(rel.index)
        print(f"  Spearman with Priority, {split}: " + ", ".join(
            f"{m} (as oriented) {z[m].rank().corr(rel.rank()):+.2f}" for m in ("commits_90d", "days_since_release")))
    return out


# ---------- 4. project size ----------

def project_size() -> pd.DataFrame:
    c = cfg()
    rows = []
    for split in ["dev", "heldout"]:
        raw = split_raw(split)
        rel = labels.relevance(labels.ratings(split))
        norm = scoring.normalize(raw, c["normalization"])
        n = len(rel)
        rank_pct = lambda s: (positions(s.reindex(rel.index)) - 1) / (n - 1)  # 0 = top, 1 = bottom
        rev = rank_pct(rel)
        for name, w in [("combined (frozen)", c["weights"]), ("cvss_only", {"severity": 1}),
                        ("without_reach", {k: v for k, v in c["weights"].items() if k != "reach"})]:
            s, _ = scoring.score(norm, w, c["missing"], PRIMARY)
            gap = rank_pct(s) - rev  # > 0: ranked lower (less urgent) than the reviewers ranked it
            for cid in rel.index:
                rows.append({"case_id": cid, "split": split, "ranking": name, "downloads_30d": raw.loc[cid, "downloads_30d"],
                             "gap": gap[cid]})
    df = pd.DataFrame(rows)
    med = df.drop_duplicates("case_id").downloads_30d.median()
    df["size"] = np.where(df.downloads_30d < med, "smaller half", "larger half")
    rng = np.random.default_rng(SEED)
    out = []
    print(f"\n== 4. by project size (all 40; split at the median downloads, {med:,.0f}/month) ==")
    print("  gap = our position - reviewers' position, as a share of the list; > 0 means ranked less urgent than reviewers did")
    for name, g in df.groupby("ranking", sort=False):
        small, large = g[g["size"] == "smaller half"].gap.to_numpy(), g[g["size"] == "larger half"].gap.to_numpy()
        boot = [rng.choice(small, len(small)).mean() - rng.choice(large, len(large)).mean() for _ in range(5000)]
        lo, hi = np.percentile(boot, [2.5, 97.5])
        out.append({"ranking": name, "gap_smaller_half": small.mean(), "gap_larger_half": large.mean(),
                    "difference": small.mean() - large.mean(), "ci_low": lo, "ci_high": hi, "n_small": len(small),
                    "n_large": len(large)})
        print(f"  {name:18} smaller half {small.mean():+.3f}   larger half {large.mean():+.3f}   "
              f"difference {small.mean() - large.mean():+.3f} [{lo:+.3f}, {hi:+.3f}]")
    rel_all = pd.concat([labels.relevance(labels.ratings(s)) for s in ["dev", "heldout"]])
    sizes = df.drop_duplicates("case_id").set_index("case_id")["size"]
    print("  reviewers' mean Priority: " + ", ".join(f"{k} {rel_all[sizes == k].mean():.2f}" for k in ["smaller half", "larger half"]))
    return pd.DataFrame(out)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--case", default="C018", help="held-out case for the worked example")
    p.add_argument("--missing", default="GHSA-248v-346w-9cwc", help="advisory with a missing signal (default: no CVSS)")
    a = p.parse_args()
    guard.require_frozen()
    worked_example(a.case).to_csv(paths.data() / "feedback_worked_example.csv", index=False)
    missing_example(a.missing)
    maintenance_sweep().to_csv(paths.data() / "feedback_maintenance_sweep.csv", index=False)
    project_size().to_csv(paths.data() / "feedback_project_size.csv", index=False)
    print(f"\n-> {paths.data()}/feedback_*.csv")


if __name__ == "__main__":
    main()
