"""Load the case list (data/cases.csv) and check it: required columns, unique IDs, valid splits, and no project
in both splits.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from fim import paths

COLUMNS = [
    "case_id", "osv_id", "cve", "package", "repo_url", "disclosure_date",
    "affected", "fixed_version", "project", "split",
]
SPLITS = {"dev", "heldout"}


class CaseListError(ValueError):
    pass


def load(path: Path | None = None) -> pd.DataFrame:
    path = path or paths.data() / "cases.csv"
    df = pd.read_csv(path, dtype=str).fillna("")
    validate(df)
    df["disclosure_date"] = pd.to_datetime(df["disclosure_date"], utc=True)
    return df


def validate(df: pd.DataFrame) -> None:
    missing = [c for c in COLUMNS if c not in df.columns]
    if missing:
        raise CaseListError(f"cases.csv is missing columns: {missing}")
    if df["case_id"].duplicated().any():
        raise CaseListError(f"duplicate case_id: {df.loc[df.case_id.duplicated(), 'case_id'].tolist()}")
    bad = set(df["split"]) - SPLITS
    if bad:
        raise CaseListError(f"unknown split values {bad}; use {SPLITS}")
    # Guardrail: development and held-out cases come from different projects.
    by_project = df.groupby("project")["split"].nunique()
    leaking = by_project[by_project > 1].index.tolist()
    if leaking:
        raise CaseListError(f"projects appear in both splits: {leaking}")
