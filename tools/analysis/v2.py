"""A post-hoc "version 2" score with bug-level signals: CVSS exploitability, EPSS and the weakness type.

Run:    python -m tools.analysis.v2
Writes: data/v2_features.csv, data/v2_results.csv
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from fim import cases as caselist, evaluate, features, guard, labels, paths
from fim.collect import epss, osv

K = 10
SEED = 0
SPLITS = 1000
BOOT = 2000

# ---------- measures ----------

V3 = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
      "UI": {"N": .85, "R": .62, "P": .62, "A": .62}}
PR = {"U": {"N": .85, "L": .62, "H": .27}, "C": {"N": .85, "L": .68, "H": .5}}


def exploitability(v: dict) -> float | None:
    vectors = {s["type"]: s["score"] for s in v.get("severity", [])}
    vec = vectors.get("CVSS_V3") or vectors.get("CVSS_V4")
    if not vec:
        return None
    m = dict(p.split(":", 1) for p in vec.split("/")[1:])
    ac = V3["AC"][m["AC"]] if m.get("AT", "N") == "N" else V3["AC"]["H"]
    scope = "C" if m.get("S") == "C" else "U"
    return 8.22 * V3["AV"][m["AV"]] * ac * PR[scope][m["PR"]] * V3["UI"][m["UI"]]


# Consequence tier per CWE, by what the weakness lets an attacker do (4 = worst).
# Fixed from the CWE definitions; every CWE in the 40 cases is listed.
CWE_TIER = {
    4: {  # run code, inject commands or queries, corrupt memory
        "CWE-74", "CWE-77", "CWE-78", "CWE-88", "CWE-89", "CWE-94", "CWE-95", "CWE-502", "CWE-434",
        "CWE-787", "CWE-120", "CWE-122", "CWE-426", "CWE-427", "CWE-913"},
    3: {  # defeat authentication, access control, cryptography or integrity; expose secrets
        "CWE-284", "CWE-287", "CWE-307", "CWE-327", "CWE-345", "CWE-347", "CWE-349", "CWE-350",
        "CWE-354", "CWE-315", "CWE-532"},
    2: {  # web-client attacks, request forgery, information disclosure, logic errors
        "CWE-79", "CWE-80", "CWE-352", "CWE-601", "CWE-918", "CWE-200", "CWE-201", "CWE-204",
        "CWE-209", "CWE-125", "CWE-641", "CWE-697", "CWE-20", "CWE-754", "CWE-662"},
    1: {  # resource exhaustion and denial of service
        "CWE-400", "CWE-770", "CWE-772", "CWE-789", "CWE-834", "CWE-1333"},
}
TIER_OF = {c: t for t, cs in CWE_TIER.items() for c in cs}


def cwe_class(v: dict) -> float | None:
    tiers = [TIER_OF[c] for c in (v.get("database_specific") or {}).get("cwe_ids", []) if c in TIER_OF]
    return float(max(tiers)) if tiers else None


def collect(cases: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for c in cases.itertuples():
        v = osv.vuln(c.osv_id)
        d = pd.Timestamp(c.disclosure_date)
        e, day = epss.near_disclosure(c.cve, d) if c.cve else (None, None)
        rows.append({"case_id": c.case_id, "exploitability": exploitability(v), "epss": e,
                     "epss_date": day, "cwe_class": cwe_class(v),
                     "cwes": " ".join((v.get("database_specific") or {}).get("cwe_ids", []))})
    return pd.DataFrame(rows).set_index("case_id")


# ---------- scoring ----------

def oriented_rank(x: pd.Series, higher_is_urgent: bool = True) -> pd.Series:
    r = x.rank(method="average")
    n = r.notna().sum()
    z = (r - 1) / (n - 1) if n > 1 else r * 0 + 0.5
    return z if higher_is_urgent else 1 - z


def combine(norm: pd.DataFrame, weights: dict[str, float]) -> pd.Series:
    """Weighted mean of oriented ranks; a missing value's weight is shared among the case's others."""
    w = pd.Series(weights, dtype=float)
    x = norm[w.index]
    wt = x.notna().mul(w, axis=1)
    return (x.fillna(0) * wt).sum(axis=1) / wt.sum(axis=1).replace(0, np.nan)


# Fixed before any variant was scored. Project-level groups keep the frozen within-group split.
FROZEN = {"cvss": 3, "downloads_30d": 1, "commits_90d": .5, "days_since_release": .5, "prior_advisories": 1}
VARIANTS = {
    "frozen (v1)": FROZEN,
    "cvss_only": {"cvss": 1},
    "A: v1 without reach": {k: v for k, v in FROZEN.items() if k != "downloads_30d"},
    "B: cvss + exploitability": {"cvss": 1, "exploitability": 1},
    "C: B + EPSS": {"cvss": 1, "exploitability": 1, "epss": 1},
    "D: B + CWE class": {"cvss": 1, "exploitability": 1, "cwe_class": 1},
    "E: all bug-level": {"cvss": 1, "exploitability": 1, "epss": 1, "cwe_class": 1},
    "F: E + project health": {"cvss": 1, "exploitability": 1, "epss": 1, "cwe_class": 1,
                              "commits_90d": .25, "days_since_release": .25, "prior_advisories": .5},
}
SINGLES = {"exploitability_only": {"exploitability": 1}, "epss_only": {"epss": 1}, "cwe_class_only": {"cwe_class": 1}}
CANDIDATES = [k for k in VARIANTS if k[1] == ":"]  # A-F: what the nested selection may choose from

LOWER = {"commits_90d"}  # fewer commits = more urgent, as in fim/signals.py


def normalized(raw: pd.DataFrame) -> pd.DataFrame:
    return pd.DataFrame({c: oriented_rank(raw[c], c not in LOWER) for c in raw.columns})


def nd(scores: pd.Series, rel: pd.Series, ties: bool = True) -> float:
    """nDCG@K. ties=True averages over tie orders (evaluate.ndcg_ties); False breaks ties by case ID,
    which flattered CVSS, a score with many repeated values (docs/RESULTS.md, sensitivity)."""
    s = scores.reindex(rel.index).rename_axis("case_id")
    if ties:
        return evaluate.ndcg_ties(s, rel, K)
    return evaluate.ndcg_at_k(evaluate.scoring.rank(s), rel, K)


def nested(raw: pd.DataFrame, rel: pd.Series, projects: pd.Series, ties: bool = True) -> dict:
    """Honest estimate of 'choose the best v2 variant, then compare with CVSS on unseen cases':
    random project-disjoint halves; pick the best of A-F on one half, score both on the other."""
    rng = np.random.default_rng(SEED)
    uniq = projects.unique()
    diffs, picks = [], []
    for _ in range(SPLITS):
        a = set(rng.permutation(uniq)[: len(uniq) // 2])
        tr = rel[projects.reindex(rel.index).isin(a)]
        te = rel[~rel.index.isin(tr.index)]
        if len(te) < K or len(tr) < K:
            continue
        ntr, nte = normalized(raw.loc[tr.index]), normalized(raw.loc[te.index])
        best = max(CANDIDATES, key=lambda v: (nd(combine(ntr, VARIANTS[v]), tr, ties), -CANDIDATES.index(v)))
        picks.append(best)
        diffs.append(nd(combine(nte, VARIANTS[best]), te, ties) - nd(combine(nte, {"cvss": 1}), te, ties))
    d = np.array(diffs)
    return {"splits": len(d), "mean_diff": d.mean(), "ci_low": np.percentile(d, 2.5),
            "ci_high": np.percentile(d, 97.5), "share_better": (d > 0).mean(), "share_tied": (d == 0).mean(),
            "picked": pd.Series(picks).value_counts(normalize=True).round(2).to_dict()}


def table(raw: pd.DataFrame, rel: pd.Series, label: str) -> pd.DataFrame:
    norm = normalized(raw.loc[rel.index])
    scores = {k: combine(norm, w) for k, w in {**VARIANTS, **SINGLES}.items()}
    rows = []
    for name, s in scores.items():
        row = {"cases": label, "ranking": name, f"ndcg@{K}": nd(s, rel), f"ndcg@{K}_by_id": nd(s, rel, ties=False),
               "spearman": s.reindex(rel.index).rank().corr(rel.rank())}
        if name != "cvss_only":
            b = evaluate.bootstrap_diff(s.reindex(rel.index).rename_axis("case_id"),
                                        scores["cvss_only"].reindex(rel.index).rename_axis("case_id"), rel, K, BOOT,
                                        ties="average")
            # the observed difference; the bootstrap gives only the interval (its mean can differ in sign)
            row.update({"minus_cvss": row[f"ndcg@{K}"] - nd(scores["cvss_only"], rel), "ci_low": b["ci_low"], "ci_high": b["ci_high"],
                        "p_better": b["p_better"]})
        rows.append(row)
    rows.append({"cases": label, "ranking": "random (expected)", f"ndcg@{K}": evaluate.random_ndcg(rel, K)})
    return pd.DataFrame(rows)


def main():
    guard.require_frozen()
    cases = caselist.load()
    base = features.wide(pd.read_parquet(paths.data() / "features.parquet"))
    extra = collect(cases)
    extra.to_csv(paths.data() / "v2_features.csv")
    raw = base.join(extra[["exploitability", "epss", "cwe_class"]]).drop(columns=["net_votes", "dependents", "scorecard"])

    rel_dev = labels.relevance(labels.ratings("dev"))
    rel_ho = labels.relevance(labels.ratings("heldout"))
    rel_all = pd.concat([rel_dev, rel_ho])
    projects = cases.set_index("case_id")["project"]

    print(f"new measures: exploitability {extra.exploitability.notna().sum()}/40, "
          f"EPSS {extra.epss.notna().sum()}/40, CWE class {extra.cwe_class.notna().sum()}/40")
    print("Spearman with reviewers' Priority (all 40):")
    for c in ["cvss", "exploitability", "epss", "cwe_class", "downloads_30d", "commits_90d", "prior_advisories"]:
        z = oriented_rank(raw[c], c not in LOWER).reindex(rel_all.index)
        print(f"  {c:18} {z.rank().corr(rel_all.rank()):+.2f}")

    out = pd.concat([table(raw, rel_all, "all 40"), table(raw, rel_ho, "held-out 26")])
    out.to_csv(paths.data() / "v2_results.csv", index=False)
    fmt = lambda x: f"{x:.3f}"
    for label, g in out.groupby("cases", sort=False):
        print(f"\n== {label} (post-hoc) ==\n" + g.drop(columns="cases").to_string(index=False, float_format=fmt))

    for ties, how in [(True, "ties averaged"), (False, "ties broken by case ID, as first reported")]:
        n = nested(raw, rel_all, projects, ties)
        print(f"\n== nested selection over {n['splits']} project-disjoint half splits ({how}) ==")
        print(f"  best-of-A-F minus CVSS on the unseen half: mean {n['mean_diff']:+.3f} "
              f"[{n['ci_low']:+.3f}, {n['ci_high']:+.3f}], better in {n['share_better']:.0%}, tied in {n['share_tied']:.0%}")
        print(f"  variant picked: {n['picked']}")
    print(f"\n-> {paths.data() / 'v2_results.csv'}")


if __name__ == "__main__":
    main()
