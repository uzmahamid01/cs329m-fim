"""Find usable PyPI advisories in OSV, draw a seeded pool of cases, and pick the conflict and representative cases.

Used by `fim candidates`, `fim select` and `fim stratify`. The result is a draft the team reviews before
data/cases.csv is frozen.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from fim.collect import osv

EARLIEST = pd.Timestamp("2018-01-01", tz="UTC")  # git history and PyPI download data are reliable from here
LATEST = pd.Timestamp("2025-06-30", tz="UTC")  # old enough that fixes and history have settled


def version_fields(v: dict, package: str) -> dict:
    """`affected` keeps every release branch with its lower bound ("<1.45.1; >=2.0.0a1, <2.8.0"), and
    `fixed_version` lists every fix, lowest first ("1.45.1, 2.8.0"), straight from the advisory.
    (The first version stored only "< last fix", which dropped lower bounds and other branches.)"""
    return {"affected": osv.affected_text(osv.version_ranges(v, package)),
            "fixed_version": ", ".join(osv.fixed_versions(v, package))}


def refresh_versions(df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Recompute `affected` and `fixed_version` for an existing case or candidate file from OSV."""
    df = df.copy()
    changed = 0
    for i, r in df.iterrows():
        v = osv.vuln(r.osv_id)
        if not v:
            continue
        new = version_fields(v, r.package)
        if not new["fixed_version"]:
            continue
        if (str(r.affected), str(r.fixed_version)) != (new["affected"], new["fixed_version"]):
            changed += 1
        df.at[i, "affected"], df.at[i, "fixed_version"] = new["affected"], new["fixed_version"]
    return df, changed


def candidates(records: list[dict] | None = None) -> pd.DataFrame:
    """One row per distinct bug: has a CVSS vector, a fixed version and a GitHub repo, disclosed in range."""
    records = records if records is not None else osv.pypi_dump()
    rows = []
    for v in records:
        if v.get("withdrawn"):
            continue
        cvss, kind = osv.cvss_base(v)
        if cvss is None:
            continue
        repo = osv.github_repo(v)
        disclosed = osv.disclosure_date(v)
        if not repo or not (EARLIEST <= disclosed <= LATEST):
            continue
        for aff in v.get("affected", []):
            pkg = aff.get("package", {}).get("name")
            fixed = osv.fixed_versions(v, pkg) if pkg else []
            if not fixed:
                continue
            cves = sorted(a for a in v.get("aliases", []) if a.startswith("CVE-"))
            # Backfilled records (e.g. a CVE-2013 first published in 2020) have no trustworthy
            # disclosure date, and the as-of rule depends on it, so skip them.
            if cves and int(cves[0].split("-")[1]) < disclosed.year - 1:
                break
            rows.append({
                "osv_id": v["id"], "cve": cves[0] if cves else "", "package": pkg.lower(),
                "repo_url": repo, "disclosure_date": disclosed.strftime("%Y-%m-%dT%H:%M:%SZ"),
                **version_fields(v, pkg), "cvss": cvss, "cvss_version": kind,
                "aliases": "|".join(sorted(osv.alias_group(v))), "summary": (v.get("summary") or "")[:160],
            })
            break
    df = pd.DataFrame(rows)
    if df.empty:
        return df
    # GHSA and PYSEC records often describe the same bug: keep one per (package, CVE), preferring GHSA.
    df["pref"] = ~df.osv_id.str.startswith("GHSA")
    df["dedup"] = np.where(df.cve != "", df.package + "|" + df.cve, df.osv_id)
    df = df.sort_values(["pref", "osv_id"]).drop_duplicates("dedup").drop(columns=["pref", "dedup"])
    df["project"] = df.repo_url.str.lower().str.removeprefix("https://github.com/")
    return df.sort_values("disclosure_date").reset_index(drop=True)


CONFLICT_GROUPS = ["reach", "maintainer_activity", "vulnerability_history"]


def conflict_scores(norm: pd.DataFrame) -> pd.Series:
    """How strongly a case's signals disagree with its severity, using leakage-safe measures only.

    `norm` is rank-normalized (1 = highest priority). For each group we average its measures, then
    take the largest gap between severity and any other group: e.g. a CVSS 9.8 bug in a package with
    almost no downloads, or a CVSS 4 bug in a hugely popular, unmaintained package.
    """
    from fim import signals

    sev = norm["cvss"]
    gaps = []
    for g in CONFLICT_GROUPS:
        cols = [m.name for m in signals.measures_in(g) if m.historical and m.name in norm]
        if cols:
            gaps.append((sev - norm[cols].mean(axis=1)).abs())
    return pd.concat(gaps, axis=1).max(axis=1).rename("conflict")


def stratify(pool: pd.DataFrame, conflict: pd.Series, n: int = 40, n_conflict: int = 12,
             per_project: int = 2, dev_fraction: float = 1 / 3, seed: int = 329) -> pd.DataFrame:
    """Pick `n_conflict` high-conflict cases plus a random representative remainder from `pool`,
    at most `per_project` per project, then split by project so both strata appear in both splits.
    Adds a `stratum` column (conflict | representative) for per-stratum analysis."""
    rng = np.random.default_rng(seed)
    pool = pool.assign(conflict=pool["case_id"].map(conflict)).drop(columns=["split", "case_id"])
    chosen, per, seen = [], {}, set()

    def take(row, stratum):
        # Two advisories for one package on one day are usually a pair fixed in the same release;
        # reviewers would rate them as near-duplicates, so keep only one.
        same_day = (row.package, str(row.disclosure_date)[:10])
        if per.get(row.project, 0) >= per_project or same_day in seen:
            return False
        per[row.project] = per.get(row.project, 0) + 1
        seen.add(same_day)
        chosen.append({**row.to_dict(), "stratum": stratum})
        return True

    for _, row in pool.sort_values("conflict", ascending=False).iterrows():
        if sum(c["stratum"] == "conflict" for c in chosen) >= n_conflict:
            break
        take(row, "conflict")
    taken = {c["osv_id"] for c in chosen}
    rest = pool[~pool.osv_id.isin(taken)]
    for i in rng.permutation(len(rest)):
        if len(chosen) >= n:
            break
        take(rest.iloc[i], "representative")
    cases = pd.DataFrame(chosen)

    # Split by project, stratified: projects holding a conflict case are split separately from the rest.
    has_conflict = cases.groupby("project")["stratum"].apply(lambda s: (s == "conflict").any())
    dev = set()
    for flag in (True, False):
        projs = rng.permutation(np.array(sorted(has_conflict[has_conflict == flag].index), dtype=object))
        dev |= set(projs[: round(len(projs) * dev_fraction)])
    cases["split"] = np.where(cases.project.isin(dev), "dev", "heldout")
    cases = cases.sort_values(["split", "project", "disclosure_date"]).reset_index(drop=True)
    cases.insert(0, "case_id", [f"C{i + 1:03d}" for i in range(len(cases))])
    return cases


def existed_at_disclosure(row) -> bool:
    """The package had a PyPI release before disclosure. Some advisories are mapped onto a package
    published later (e.g. a C library CVE attached to new Python bindings); signals for them are meaningless."""
    from fim.collect import pypi

    return pypi.last_release_before(row["package"], pd.Timestamp(row["disclosure_date"])) is not None


def has_scorecard(row, checks: list[str]) -> bool:
    """The repo is in the public OpenSSF Scorecard dataset with at least one of `checks` scored,
    so every case has all six signals instead of a missing security-practices value."""
    from fim.collect import scorecard

    return scorecard.mean_score(row["repo_url"], checks)[0] is not None


def select(cand: pd.DataFrame, n: int = 40, per_project: int = 2, dev_fraction: float = 1 / 3,
           seed: int = 329, keep=lambda row: True) -> pd.DataFrame:
    """Seeded draw of `n` cases taking up to `per_project` (max 3) from each shuffled project,
    so 40 cases span at least 20 projects. Projects, not cases, are split into dev and held-out.
    `keep(row)` filters cases lazily, so only drawn candidates are checked against the network."""
    if not 1 <= per_project <= 3:
        raise ValueError("per_project must be 1-3 (plan: no more than 3 cases per project)")
    rng = np.random.default_rng(seed)
    projects = rng.permutation(np.array(sorted(cand.project.unique()), dtype=object))
    picked: list[pd.DataFrame] = []
    remaining = n
    for p in projects:
        if remaining <= 0:
            break
        pool = cand[cand.project == p].sample(frac=1, random_state=seed)
        take = pool[[bool(keep(r)) for _, r in pool.iterrows()]].head(min(per_project, remaining))
        if take.empty:
            continue
        picked.append(take)
        remaining -= len(take)
    cases = pd.concat(picked).reset_index(drop=True)
    chosen = rng.permutation(np.array(sorted(cases.project.unique()), dtype=object))
    dev = set(chosen[: max(1, round(len(chosen) * dev_fraction))])
    cases["split"] = np.where(cases.project.isin(dev), "dev", "heldout")
    cases = cases.sort_values(["split", "project", "disclosure_date"]).reset_index(drop=True)
    cases.insert(0, "case_id", [f"C{i + 1:03d}" for i in range(len(cases))])
    return cases
