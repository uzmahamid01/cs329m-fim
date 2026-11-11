"""Build the feature table: one row per (case, measure), measured as of the disclosure date.

Every row records where the value came from, the timestamp of the data (`as_of`) and whether that
timestamp is exact. A row with an exact as-of date after disclosure is a leak and fails the build;
snapshot-only sources (deps.dev, Scorecard) are allowed but carry `exact=False` and show a flag.
Votes are not stored here: they are joined at scoring time so held-out votes stay sealed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

import pandas as pd

from fim import signals
from fim.collect import depsdev, downloads, github, osv, pypi, scorecard


class AsOfViolation(ValueError):
    pass


@dataclass
class Feature:
    case_id: str
    feature: str
    raw: float | None
    as_of: pd.Timestamp | None
    source: str
    exact: bool
    missing: bool
    note: str = ""


def _row(case, name, raw, as_of, *, exact=True, note=""):
    m = signals.BY_NAME[name]
    return Feature(case.case_id, name, None if raw is None else float(raw), as_of, m.source,
                   exact, raw is None, note)


def collect_case(case, scorecard_checks: list[str]) -> list[Feature]:
    d = case.disclosure_date
    rows: list[Feature] = []

    def attempt(name, fn, *, exact=True):
        try:
            raw, as_of, note = fn()
        except Exception as e:  # a failing source becomes a flagged missing value, not a crash
            raw, as_of, note = None, None, f"error: {type(e).__name__}: {e}"[:200]
        rows.append(_row(case, name, raw, as_of, exact=exact, note=note))

    def cvss():
        v = osv.vuln(case.osv_id)
        score, kind = osv.cvss_base(v) if v else (None, None)
        return score, d, kind or "no CVSS vector"

    def downloads_30d():
        n = downloads.downloads_before(case.case_id, case.package, d)
        return n, d, "" if n is not None else "no BigQuery project or manual count"

    def dependents():
        ver = depsdev.default_version(case.package)
        n = depsdev.dependents(case.package, ver) if ver else None
        return n, pd.Timestamp.now(tz="UTC"), f"version {ver}; current snapshot"

    def commits_90d():
        return github.commits_before(case.repo_url, d), d, ""

    def days_since_release():
        last = pypi.last_release_before(case.package, d)
        return (None if last is None else (d - last).days), last, "" if last else "no PyPI release before disclosure"

    def scorecard_mean():
        score, when = scorecard.mean_score(case.repo_url, scorecard_checks)
        if score is None:
            return None, None, "repo not in the public Scorecard dataset"
        return score, when, f"snapshot of {when:%Y-%m-%d}"

    def prior():
        v = osv.vuln(case.osv_id)
        exclude = osv.alias_group(v) if v else {case.osv_id}
        return osv.prior_advisories(case.package, d, exclude), d, ""

    attempt("cvss", cvss)
    attempt("downloads_30d", downloads_30d)
    attempt("dependents", dependents, exact=False)
    attempt("commits_90d", commits_90d)
    attempt("days_since_release", days_since_release)
    attempt("scorecard", scorecard_mean, exact=False)
    attempt("prior_advisories", prior)
    return rows


def build(cases: pd.DataFrame, scorecard_checks: list[str]) -> pd.DataFrame:
    rows = [asdict(f) for case in cases.itertuples() for f in collect_case(case, scorecard_checks)]
    df = pd.DataFrame(rows)
    df["as_of"] = pd.to_datetime(df["as_of"], utc=True)
    check_as_of(df, cases)
    return df


def check_as_of(features: pd.DataFrame, cases: pd.DataFrame) -> None:
    """Fail on any exact feature whose data is dated after disclosure."""
    merged = features.merge(cases[["case_id", "disclosure_date"]], on="case_id")
    leaks = merged[merged.exact & merged.as_of.notna() & (merged.as_of > merged.disclosure_date)]
    if not leaks.empty:
        raise AsOfViolation("post-disclosure data in features:\n" + leaks[["case_id", "feature", "as_of"]].to_string())


def wide(features: pd.DataFrame, votes: pd.Series | None = None) -> pd.DataFrame:
    """Case x measure matrix of raw values (NaN = missing), with votes joined in when given."""
    w = features.pivot(index="case_id", columns="feature", values="raw")
    w["net_votes"] = votes.reindex(w.index) if votes is not None else float("nan")
    return w[[m.name for m in signals.MEASURES]]
