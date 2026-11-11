"""Collect returned rating sheets and file them where the pipeline reads them.

    python -m tools.packets.collect --round pilot ratings_R1_pilot.csv ratings_R2_pilot.csv
    python -m tools.packets.collect ratings_R1_full.csv ratings_R2_full.csv

Codes are mapped back to case IDs with data/packets/<round>/key.csv, then rows are routed by split:
    pilot round       -> data/labels/pilot/ratings.csv   (thrown away after the rubric is frozen)
    development cases -> data/labels/ratings.csv
    held-out cases    -> data/labels/sealed/ratings.csv  (unreadable until weights are frozen)
Re-collecting a reviewer replaces their earlier rows. Held-out values are never printed.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd
import yaml

from fim import paths

HERE = Path(__file__).resolve().parent
OUT_COLUMNS = ["case_id", "reviewer", "priority", "impact", "exploitability", "exposure", "confidence", "notes"]


def _ranges() -> dict[str, set[int]]:
    qs = yaml.safe_load((HERE / "rubric.yaml").read_text())["questions"]
    return {q["key"]: {int(k) for k in q["scale"]} for q in qs}


def read_sheets(files: list[str], key: pd.DataFrame) -> pd.DataFrame:
    """Validate every sheet and return rows with case_id and split attached. Raises on any problem."""
    ranges, frames, problems = _ranges(), [], []
    for f in files:
        df = pd.read_csv(f, dtype=str).fillna("")
        missing = {"reviewer", "code", *ranges} - set(df.columns)
        if missing:
            raise SystemExit(f"{f}: missing columns {sorted(missing)}")
        df = df[df[list(ranges)].ne("").any(axis=1)].copy()  # skip rows the reviewer left blank
        for col, ok in ranges.items():
            # spreadsheets often save whole numbers as "4.0"
            df[col] = df[col].str.strip().str.replace(r"^(\d+)\.0+$", r"\1", regex=True)
            bad = df[(df[col] != "") & ~df[col].isin({str(v) for v in ok})]
            problems += [f"{f}: {r.code} {col}={r[col]!r} (allowed {sorted(ok)})" for _, r in bad.iterrows()]
        no_pri = df[df.priority == ""]
        problems += [f"{f}: {c} has ratings but no priority" for c in no_pri.code]
        unknown = set(df.code) - set(key.code)
        problems += [f"{f}: unknown code {c}" for c in sorted(unknown)]
        frames.append(df.assign(_file=f))
    rows = pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()
    dup = rows[rows.duplicated(["reviewer", "code"], keep=False)]
    problems += [f"{r.code} rated twice by {r.reviewer}" for _, r in dup.drop_duplicates(["reviewer", "code"]).iterrows()]
    if problems:
        raise SystemExit("Fix these before collecting:\n  " + "\n  ".join(problems))
    rows = rows.merge(key[["code", "case_id", "split"]], on="code")
    for col in ranges:
        rows[col] = pd.to_numeric(rows[col], errors="coerce").astype("Int64")
    if "notes" not in rows:
        rows["notes"] = ""
    return rows


def merge_into(path: Path, new: pd.DataFrame) -> int:
    """Write `new` into `path`, replacing earlier rows from the same reviewers. Returns rows written."""
    new = new[OUT_COLUMNS]
    if path.exists():
        old = pd.read_csv(path, dtype={"case_id": str})
        old = old[~old.reviewer.isin(set(new.reviewer))]
        new = pd.concat([old, new], ignore_index=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    new.sort_values(["case_id", "reviewer"]).to_csv(path, index=False)
    return len(new)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("files", nargs="+")
    p.add_argument("--round", choices=["pilot", "full"], default="full")
    a = p.parse_args()

    key = pd.read_csv(paths.data() / "packets" / a.round / "key.csv", dtype=str)
    rows = read_sheets(a.files, key)

    for reviewer, g in rows.groupby("reviewer"):
        print(f"{reviewer}: {len(g)} of {len(key)} cases rated")
    if a.round == "pilot":
        n = merge_into(paths.labels() / "pilot" / "ratings.csv", rows)
        print(f"-> data/labels/pilot/ratings.csv ({n} rows)")
        return
    dev, held = rows[rows.split == "dev"], rows[rows.split == "heldout"]
    if len(dev):
        print(f"-> data/labels/ratings.csv ({merge_into(paths.labels() / 'ratings.csv', dev)} rows)")
    if len(held):
        print(f"-> data/labels/sealed/ratings.csv ({merge_into(paths.sealed() / 'ratings.csv', held)} rows, sealed)")


if __name__ == "__main__":
    main()
