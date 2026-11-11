"""Case-list rules and per-case details shared by build.py (makes the page) and apply.py (writes cases.csv).

Rules every case list must keep, checked again when decisions are applied:
  * at most PER_PROJECT cases per project
  * no project in both the dev and held-out splits
  * no two advisories for the same package on the same day (near-duplicates for reviewers)
"""

from __future__ import annotations

import re
import zlib

import numpy as np
import pandas as pd

from fim import cases as caselist
from fim import features as featmod
from fim import score as scoring
from fim import signals
from tools.common.sources import fixed_on_pypi

PER_PROJECT = 2
REASONS = [
    "Wrong or moved repository",
    "Not really a PyPI package issue",
    "Near-duplicate of another case",
    "Advisory too thin to judge",
    "Disclosure date looks wrong",
    "Other",
]


def _norm_name(s: str) -> str:
    s = s.lower().rsplit("/", 1)[-1]
    s = re.sub(r"^(python|py)[-_]?", "", s)
    return re.sub(r"[-_.]", "", s)


def day(s) -> str:
    return str(s)[:10]


def flags(row: pd.Series, draft: pd.DataFrame, details: str, feats: pd.DataFrame) -> list[str]:
    """Automatic checks a human should look at. None of them reject a case by themselves."""
    out = []
    repo, pkg = _norm_name(row.repo_url), _norm_name(row.package)
    if repo and pkg and pkg not in repo and repo not in pkg:
        out.append(f"Repo name ({row.repo_url.rsplit('/', 1)[-1]}) differs from the package name. Check it is the source repo.")
    same = draft[(draft.package == row.package) & (draft.disclosure_date.map(day) == day(row.disclosure_date))
                 & (draft.osv_id != row.osv_id)]
    if len(same):
        out.append(f"Same package and disclosure day as {', '.join(same.case_id)}.")
    if len(details) < 120:
        out.append("Short advisory text. Reviewers may not have enough to judge.")
    if not fixed_on_pypi(row.package, row.fixed_version):
        out.append(f"Fixed version {row.fixed_version} is not on PyPI. The advisory may belong to a different distribution.")
    for f in feats.itertuples():
        if f.missing:
            out.append(f"Missing signal: {signals.BY_NAME[f.feature].label}.")
    return out


def signal_rows(case_id: str, feats: pd.DataFrame, pct: pd.DataFrame | None) -> list[dict]:
    f = feats[feats.case_id == case_id].set_index("feature") if not feats.empty else pd.DataFrame()
    rows = []
    for m in signals.MEASURES:
        if m.name == "net_votes":
            continue
        rec = f.loc[m.name] if m.name in f.index else None
        raw = None if rec is None or pd.isna(rec.raw) else float(rec.raw)
        p = None
        if pct is not None and m.name in pct.columns and case_id in pct.index and not pd.isna(pct.loc[case_id, m.name]):
            p = float(pct.loc[case_id, m.name])
        rows.append({"name": m.name, "label": m.label, "group": signals.GROUPS[m.group], "historical": m.historical,
                     "direction": signals.direction_text(m), "raw": raw, "priority_pct": p,
                     "note": "" if rec is None else str(rec.note)})
    return rows


def priority_percentiles(feats: pd.DataFrame, ids) -> pd.DataFrame:
    """Each measure rank-normalized across `ids` and oriented so 1 = highest priority."""
    return scoring.normalize(featmod.wide(feats[feats.case_id.isin(ids)]), "rank")


def conflict_reason(case_id: str, pct: pd.DataFrame) -> str:
    """A plain-language reason a case counts as a conflict case."""
    if case_id not in pct.index:
        return ""
    sev = pct.loc[case_id, "cvss"]
    groups = {"reach": ["downloads_30d"], "maintainer activity": ["commits_90d", "days_since_release"],
              "vulnerability history": ["prior_advisories"]}
    gaps = {g: sev - pct.loc[case_id, cols].mean() for g, cols in groups.items()}
    g = max(gaps, key=lambda k: abs(gaps[k]))
    other = pct.loc[case_id, groups[g]].mean()
    hi_lo = lambda x: "high" if x >= 0.5 else "low"
    return f"Severity ranks {hi_lo(sev)} ({sev:.0%}) but {g} ranks {hi_lo(other)} ({other:.0%}) among the draft cases."


def replacement_options(draft: pd.DataFrame, pool: pd.DataFrame, case_id: str,
                        exclude: set[str] = frozenset(), limit: int = 6) -> list[dict]:
    """Pool cases that could replace `case_id` without breaking the case-list rules."""
    x = draft[draft.case_id == case_id].iloc[0]
    others = draft[draft.case_id != case_id]
    used = set(draft.osv_id) | set(exclude)
    per = others.project.value_counts()
    split_of = dict(zip(others.project, others.split))
    days = set(zip(others.package, others.disclosure_date.map(day)))
    out = []
    for r in pool.itertuples(index=False):
        if r.osv_id in used or per.get(r.project, 0) >= PER_PROJECT or (r.package, day(r.disclosure_date)) in days:
            continue
        if not fixed_on_pypi(r.package, r.fixed_version):
            continue  # same check as the "fixed version is not on PyPI" flag: likely another distribution
        conflict = float(r.conflict) if str(getattr(r, "conflict", "")) not in ("", "nan") else None
        out.append({"osv_id": r.osv_id, "cve": r.cve, "package": r.package, "project": r.project,
                    "repo_url": r.repo_url, "disclosure_date": day(r.disclosure_date), "cvss": r.cvss,
                    "summary": r.summary, "conflict": conflict, "split": split_of.get(r.project, x.split)})
    if x.get("stratum") == "conflict":
        out.sort(key=lambda c: -(c["conflict"] or 0))
    else:  # representative slots get a seeded random order, so suggestions stay put between builds
        rng = np.random.default_rng(zlib.crc32(case_id.encode()))
        out = [out[i] for i in rng.permutation(len(out))]
    return out[:limit]


def swap(draft: pd.DataFrame, pool: pd.DataFrame, case_id: str, new_osv: str, exclude: set[str]) -> pd.DataFrame:
    """Replace `case_id` with pool case `new_osv`, keeping its case ID and stratum."""
    allowed = {c["osv_id"]: c for c in replacement_options(draft, pool, case_id, exclude, limit=100_000)}
    if new_osv not in allowed:
        raise ValueError(f"{new_osv} cannot replace {case_id}: it would break the case-list rules or is already used")
    draft = draft.copy()
    i = draft.index[draft.case_id == case_id][0]
    new = pool[pool.osv_id == new_osv].iloc[0]
    for c in draft.columns:
        if c in new.index and c not in ("case_id", "split", "stratum"):
            draft.at[i, c] = new[c]
    draft.at[i, "split"] = allowed[new_osv]["split"]
    return draft


def validate(df: pd.DataFrame) -> None:
    caselist.validate(df)
    over = df.project.value_counts()
    if (over > PER_PROJECT).any():
        raise ValueError(f"more than {PER_PROJECT} cases for {over[over > PER_PROJECT].index.tolist()}")
    dup = df.assign(day=df.disclosure_date.map(day)).duplicated(["package", "day"])
    if dup.any():
        raise ValueError(f"same package and day: {df[dup].case_id.tolist()}")
