"""Build blind rating packets for the outside reviewers.

    python -m tools.packets.build --reviewers R1 R2 --round pilot     # 5 development cases, same for both
    python -m tools.packets.build --reviewers R1 R2                    # every case in data/cases.csv

Each reviewer gets one self-contained HTML file that works offline: the rubric, then every case in that
reviewer's own random order, with a rating form that autosaves in the browser and downloads a CSV.
Cases carry neutral codes instead of IDs. CVE, OSV and GHSA IDs are left out because looking them up
shows the CVSS score. Severity statements are removed from the advisory text and only fix links are
kept (tools/packets/redact.py). Nothing from our signals appears.

Output, under data/packets/<round>/ (git-ignored; send each reviewer only their own folder):
    key.csv                              code -> case_id and split. Never send this to reviewers.
    <reviewer>/packet_<reviewer>.html    the packet
    <reviewer>/ratings_<reviewer>.csv    a blank sheet, for anyone who prefers a spreadsheet
"""

from __future__ import annotations

import argparse
import re
import zlib
from pathlib import Path

import numpy as np
import pandas as pd
import yaml

from fim import paths
from tools.common import page
from tools.common.sources import advisory, cwe_list, package_description
from tools.packets.redact import fix_links, redact

HERE = Path(__file__).resolve().parent
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L
MINUTES_PER_CASE = 9
RATING_COLUMNS = ["reviewer", "code", "priority", "impact", "exploitability", "exposure", "confidence", "notes"]


def codes(case_ids: list[str], seed: int) -> dict[str, str]:
    """A distinct neutral 4-character code per case, stable for a given case list and seed."""
    rng = np.random.default_rng(seed)
    out, used = {}, set()
    for cid in sorted(case_ids):
        while True:
            c = "".join(rng.choice(list(ALPHABET), 4))
            if c not in used:
                used.add(c)
                out[cid] = c
                break
    return out


def reviewer_order(items: list, reviewer: str, round_: str) -> list:
    rng = np.random.default_rng(zlib.crc32(f"{round_}:{reviewer}".encode()))
    return [items[i] for i in rng.permutation(len(items))]


def case_card(row: pd.Series, code: str) -> dict:
    adv = advisory(row.osv_id)
    title, n1 = redact(adv["summary"] or row.get("summary", ""))
    details, n2 = redact(adv["details"])
    return {
        "code": code, "package": row.package, "description": package_description(row.package),
        "disclosed": str(row.disclosure_date)[:10], "affected": row.affected, "fixed": row.fixed_version,
        "cwes": cwe_list(adv["cwes"]), "title": title, "details": details, "fixes": fix_links(adv["refs"]),
        "redactions": n1 + n2,
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--reviewers", nargs="+", required=True, help="pseudonymous IDs, e.g. R1 R2 (no names)")
    p.add_argument("--round", choices=["pilot", "full"], default="full")
    p.add_argument("--cases", default=str(paths.data() / "cases.csv"))
    p.add_argument("--pilot-size", type=int, default=5)
    p.add_argument("--seed", type=int, default=329)
    a = p.parse_args()
    for r in a.reviewers:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,20}", r):
            raise SystemExit(f"reviewer ID {r!r}: use short pseudonyms like R1 (letters, digits, - and _)")

    cases = pd.read_csv(a.cases, dtype=str).fillna("")
    code_of = codes(cases.case_id.tolist(), a.seed)
    if a.round == "pilot":
        dev = cases[cases.split == "dev"].sample(frac=1, random_state=a.seed)
        cases = dev.head(a.pilot_size)
    cards = {r.case_id: case_card(r, code_of[r.case_id]) for _, r in cases.iterrows()}

    out_dir = paths.data() / "packets" / a.round
    out_dir.mkdir(parents=True, exist_ok=True)
    key = pd.DataFrame([{"code": code_of[r.case_id], "case_id": r.case_id, "split": r.split, "osv_id": r.osv_id,
                         "package": r.package, "redactions": cards[r.case_id]["redactions"],
                         "fix_links": len(cards[r.case_id]["fixes"])} for _, r in cases.iterrows()])
    key.to_csv(out_dir / "key.csv", index=False)

    questions = yaml.safe_load((HERE / "rubric.yaml").read_text())["questions"]
    built = pd.Timestamp.now(tz="UTC").strftime("%Y-%m-%d %H:%M UTC")
    for reviewer in a.reviewers:
        ordered = reviewer_order(list(cards.values()), reviewer, a.round)
        data = {"reviewer": reviewer, "round": a.round, "built_at": built, "minutes_per_case": MINUTES_PER_CASE,
                "questions": questions, "columns": RATING_COLUMNS, "cases": ordered}
        rdir = out_dir / reviewer
        page.build(HERE / "packet.html", data, rdir / f"packet_{reviewer}.html")
        pd.DataFrame([{"reviewer": reviewer, "code": c["code"]} for c in ordered],
                     columns=RATING_COLUMNS).to_csv(rdir / f"ratings_{reviewer}.csv", index=False)

    print(f"{a.round}: {len(cards)} cases x {len(a.reviewers)} reviewers -> {out_dir}")
    print(f"severity statements removed: {int(key.redactions.sum())} across {int((key.redactions > 0).sum())} cases")
    if (key.fix_links == 0).any():
        print(f"no fix link for: {', '.join(key[key.fix_links == 0].code)} (reviewers see the advisory only)")
    print("Send each reviewer only their own folder. Keep key.csv private.")


if __name__ == "__main__":
    main()
