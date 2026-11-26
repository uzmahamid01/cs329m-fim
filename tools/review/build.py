"""Build the team review page: the draft cases with advisories, signals, automatic checks and
replacement suggestions, baked into tools/review/dist/index.html.

    FIM_BQ_PROJECT=fim-pypi python -m tools.review.build

Inputs: data/cases.draft.csv, data/pool.csv, data/features.parquet (from
`fim --cases data/cases.draft.csv features`). Everything else comes from the data/raw cache.
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

import pandas as pd
import yaml

from fim import features as featmod
from fim import paths
from tools.common import page
from tools.common.sources import advisory, cwe_list
from tools.review.shared import REASONS, conflict_reason, flags, priority_percentiles, replacement_options, signal_rows

HERE = Path(__file__).resolve().parent


def candidate_features(pool: pd.DataFrame, osv_ids: set[str]) -> pd.DataFrame:
    """Signals for suggested replacements. Sources are cached from the pool run, so this is fast."""
    checks = yaml.safe_load((paths.configs() / "settings.yaml").read_text())["scorecard_checks"]
    sub = pool[pool.osv_id.isin(osv_ids)].copy()
    sub["disclosure_date"] = pd.to_datetime(sub.disclosure_date, utc=True)
    return pd.DataFrame([asdict(f) for c in sub.itertuples(index=False) for f in featmod.collect_case(c, checks)])


def main() -> None:
    draft = pd.read_csv(paths.data() / "cases.draft.csv", dtype=str).fillna("")
    pool = pd.read_csv(paths.data() / "pool.csv", dtype=str).fillna("")
    feats = pd.read_parquet(paths.data() / "features.parquet")
    missing = set(draft.case_id) - set(feats.case_id)
    if missing:
        raise SystemExit(f"features.parquet is missing {sorted(missing)}; run `fim --cases data/cases.draft.csv features`")
    feats = feats[feats.case_id.isin(draft.case_id)]
    pct = priority_percentiles(feats, draft.case_id)

    cases, options = [], {}
    for _, row in draft.iterrows():
        adv = advisory(row.osv_id)
        opts = replacement_options(draft, pool, row.case_id)
        options[row.case_id] = [{"osv_id": o["osv_id"], "split": o["split"]} for o in opts]
        cases.append({
            **{k: row[k] for k in ("case_id", "osv_id", "cve", "package", "repo_url", "disclosure_date",
                                   "affected", "fixed_version", "project", "split", "stratum", "summary")},
            "cvss": float(row.cvss) if row.cvss else None,
            "conflict_reason": conflict_reason(row.case_id, pct) if row.stratum == "conflict" else "",
            "details": adv["details"], "refs": adv["refs"],
            "cwes": [f"{c['id']} {c['name']}".strip() for c in cwe_list(adv["cwes"])],
            "signals": signal_rows(row.case_id, feats, pct),
            "flags": flags(row, draft, adv["details"], feats[feats.case_id == row.case_id]),
        })

    # Every unused pool case, so a replacement chosen outside the 6 suggestions still shows its details.
    cand_ids = {o["osv_id"] for opts in options.values() for o in opts} | (set(pool.osv_id) - set(draft.osv_id))
    cfeats = candidate_features(pool, cand_ids)  # rows keyed by the pool's own case_id
    candidates = {}
    for _, r in pool[pool.osv_id.isin(cand_ids)].iterrows():
        adv = advisory(r.osv_id)
        candidates[r.osv_id] = {
            "osv_id": r.osv_id, "cve": r.cve, "package": r.package, "project": r.project, "repo_url": r.repo_url,
            "disclosure_date": r.disclosure_date[:10], "cvss": float(r.cvss) if r.cvss else None,
            "summary": r.summary, "conflict": float(r.conflict) if r.get("conflict") else None,
            "details": adv["details"], "refs": adv["refs"], "signals": signal_rows(r.case_id, cfeats, None),
        }

    data = {
        "built_at": pd.Timestamp.now(tz="UTC").strftime("%Y-%m-%d %H:%M UTC"),
        "reasons": REASONS, "cases": cases, "options": options, "candidates": candidates,
        "counts": {"cases": len(draft), "projects": int(draft.project.nunique()),
                   "dev": int((draft.split == "dev").sum()), "heldout": int((draft.split == "heldout").sum()),
                   "conflict": int((draft.stratum == "conflict").sum())},
    }
    out = page.build(HERE / "page.html", data, HERE / "dist" / "index.html")
    print(f"{len(cases)} cases, {len(candidates)} replacement candidates -> {out} ({out.stat().st_size / 1024:.0f} KB)")


if __name__ == "__main__":
    main()
