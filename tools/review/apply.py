"""Apply the team's review decisions and write the frozen case list, data/cases.csv.

    python -m tools.review.apply              # reads tools/review/decisions.json
    python -m tools.review.apply --dry-run    # show what would change, write nothing
    python -m tools.review.apply --force      # overwrite an existing data/cases.csv

decisions.json is the review page's Export (or what Claude pulls from the page):
    {"decisions": {"C001": {"status": "keep"}, "C007": {"status": "replace", "replacement": "GHSA-..."},
                   "C012": {"status": "drop"}}}
Every draft case needs a decision. Replacements are re-checked against the case-list rules.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

from fim import cases as caselist
from fim import paths
from tools.review.shared import swap, validate

HERE = Path(__file__).resolve().parent


def apply(draft: pd.DataFrame, pool: pd.DataFrame, decisions: dict) -> tuple[pd.DataFrame, list[str]]:
    undecided = [c for c in draft.case_id if decisions.get(c, {}).get("status") not in ("keep", "replace", "drop")]
    if undecided:
        raise SystemExit(f"{len(undecided)} cases have no team decision yet: {', '.join(undecided)}")
    log, out = [], draft.copy()
    removed = {r.osv_id for r in draft.itertuples() if decisions[r.case_id]["status"] != "keep"}
    for cid in draft.case_id:
        d = decisions[cid]
        old = draft.loc[draft.case_id == cid].iloc[0]
        if d["status"] == "replace":
            out = swap(out, pool, cid, d["replacement"], exclude=removed)
            new = out.loc[out.case_id == cid].iloc[0]
            log.append(f"{cid}: {old.package} ({old.osv_id}) -> {new.package} ({new.osv_id}, {new.split})")
        elif d["status"] == "drop":
            out = out[out.case_id != cid]
            log.append(f"{cid}: dropped {old.package} ({old.osv_id})")
    validate(out)
    return out, log


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--decisions", default=str(HERE / "decisions.json"))
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--force", action="store_true")
    a = p.parse_args()

    draft = pd.read_csv(paths.data() / "cases.draft.csv", dtype=str).fillna("")
    pool = pd.read_csv(paths.data() / "pool.csv", dtype=str).fillna("")
    decisions = json.loads(Path(a.decisions).read_text())["decisions"]
    final, log = apply(draft, pool, decisions)

    print("\n".join(log) or "No changes: every case kept.")
    print(f"\n{len(final)} cases, {final.project.nunique()} projects; "
          f"dev {int((final.split == 'dev').sum())}, held-out {int((final.split == 'heldout').sum())}; "
          f"conflict {int((final.stratum == 'conflict').sum())}")
    if a.dry_run:
        return
    target = paths.data() / "cases.csv"
    if (paths.labels() / "ratings.csv").exists() or (paths.sealed() / "ratings.csv").exists():
        raise SystemExit("Ratings already exist. Changing the case list now would break the evaluation.")
    if target.exists() and not a.force:
        raise SystemExit("data/cases.csv already exists. Pass --force to overwrite it.")
    final[caselist.COLUMNS + ["stratum"]].sort_values("case_id").to_csv(target, index=False)
    print(f"-> {target}\nNext: fim features   (rebuild the feature table for the final list)")


if __name__ == "__main__":
    main()
