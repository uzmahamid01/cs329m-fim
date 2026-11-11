"""Reviewer ratings and community votes.

Files (dev cases in data/labels/, held-out cases in data/labels/sealed/):
  ratings.csv  case_id, reviewer, priority, impact, exploitability, exposure, confidence, notes
               (priority and the supporting dimensions are 1-5; confidence is 1-3; see docs/RUBRIC.md)
  votes.csv    case_id, voter, vote, explanation                    (vote is +1 or -1)

`priority` (the reviewer's holistic fix-first judgment) is the relevance grade. Files that use the
proposal's impact / breadth / urgency columns without `priority` fall back to their mean.
Only the evaluation harness reads ratings; votes enter the score as a feature.
"""

from __future__ import annotations

import pandas as pd

from fim import guard, paths

PRIORITY = "priority"
SUPPORTING = ["impact", "exploitability", "exposure"]
LEGACY = ["impact", "breadth", "urgency"]
RATING_DIMS = LEGACY  # kept for older rating files


def grade_columns(df: pd.DataFrame) -> list[str]:
    """Columns that define each reviewer's grade for a case."""
    if PRIORITY in df.columns:
        return [PRIORITY]
    cols = [c for c in LEGACY if c in df.columns]
    if not cols:
        raise ValueError(f"ratings need a `{PRIORITY}` column (or the legacy {LEGACY})")
    return cols


def _read(name: str, split: str) -> pd.DataFrame:
    if split == "heldout":
        guard.require_frozen()
        path = paths.sealed() / name
    else:
        path = paths.labels() / name
    if not path.exists():
        return pd.DataFrame()
    return pd.read_csv(path, dtype={"case_id": str})


def ratings(split: str) -> pd.DataFrame:
    df = _read("ratings.csv", split)
    if df.empty:
        return df
    for c in {PRIORITY, *SUPPORTING, *LEGACY} & set(df.columns):
        if not df[c].dropna().between(1, 5).all():
            raise ValueError(f"ratings.{c} must be in 1-5")
    if df[grade_columns(df)].isna().any().any():
        raise ValueError(f"every rating needs {grade_columns(df)}")
    return df


def reviewer_grades(ratings_df: pd.DataFrame) -> pd.Series:
    """Each reviewer's grade per row: `priority`, or the mean of the legacy dimensions."""
    return ratings_df[grade_columns(ratings_df)].mean(axis=1)


def relevance(ratings_df: pd.DataFrame) -> pd.Series:
    """One graded relevance per case (1-5): the mean over reviewers of each reviewer's grade."""
    return reviewer_grades(ratings_df).groupby(ratings_df["case_id"]).mean().rename("relevance")


def net_votes(split: str) -> pd.Series:
    df = _read("votes.csv", split)
    if df.empty:
        return pd.Series(dtype=float, name="net_votes")
    if not df["vote"].isin([1, -1]).all():
        raise ValueError("votes.vote must be +1 or -1")
    return df.groupby("case_id")["vote"].sum().astype(float).rename("net_votes")


def vote_counts(split: str) -> pd.Series:
    df = _read("votes.csv", split)
    return df.groupby("case_id").size() if not df.empty else pd.Series(dtype=int)
