"""Count GitHub reactions and comments on each bug's fix discussion (up to 30 days after disclosure), as a
stand-in for community votes.

Run:    python -m tools.analysis.reactions   (needs GITHUB_TOKEN or a logged-in `gh`)
Writes: data/reactions_features.csv, data/reactions_results.csv
"""

from __future__ import annotations

import os
import re
import subprocess
from functools import lru_cache

import pandas as pd

from fim import cases as caselist, evaluate, features, guard, http, labels, paths
from fim.collect import osv
from tools.analysis import v2

API = "https://api.github.com"
WINDOW = pd.Timedelta(days=30)
THREAD = re.compile(r"https://github\.com/([^/]+/[^/]+)/(?:issues|pull)/(\d+)")
COMMIT = re.compile(r"https://github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{7,40})")
MEASURES = ["net_reactions", "reactions", "comments"]


@lru_cache(maxsize=1)
def headers() -> dict:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    env = paths.root() / "fim" / ".env"
    if not token and env.exists():
        for line in env.read_text().splitlines():
            k, _, v = line.partition("=")
            if k.strip() in ("GITHUB_TOKEN", "GH_TOKEN"):
                token = v.strip().strip("'\"")
    if not token:
        try:
            token = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            raise SystemExit("needs a GitHub token: set GITHUB_TOKEN or log in with `gh auth login`")
    return {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}


def pages(url: str) -> list:
    out, page = [], 1
    while True:
        body = http.get_json("github_api", f"{url}{'&' if '?' in url else '?'}per_page=100&page={page}", headers())
        if not body:
            return out
        out += body
        if len(body) < 100:
            return out
        page += 1


def threads(v: dict) -> set[tuple[str, int]]:
    found = set()
    for ref in v.get("references", []):
        u = ref["url"]
        if m := THREAD.match(u):
            found.add((m.group(1).lower(), int(m.group(2))))
        elif m := COMMIT.match(u):
            for pr in pages(f"{API}/repos/{m.group(1)}/commits/{m.group(2)}/pulls"):
                found.add((m.group(1).lower(), int(pr["number"])))
    return found


def activity(repo: str, number: int, until: pd.Timestamp) -> dict:
    ts = lambda x: pd.Timestamp(x["created_at"])
    rx = [r for r in pages(f"{API}/repos/{repo}/issues/{number}/reactions") if ts(r) <= until]
    cm = [c for c in pages(f"{API}/repos/{repo}/issues/{number}/comments") if ts(c) <= until]
    return {"net_reactions": sum(r["content"] == "+1" for r in rx) - sum(r["content"] == "-1" for r in rx),
            "reactions": len(rx), "comments": len(cm)}


def collect() -> pd.DataFrame:
    rows = []
    for c in caselist.load().itertuples():
        v = osv.vuln(c.osv_id)
        until = osv.disclosure_date(v) + WINDOW
        ts = sorted(threads(v))
        row = {"case_id": c.case_id, "threads": len(ts), "thread_urls": " ".join(f"{r}#{n}" for r, n in ts)}
        if ts:
            acts = [activity(r, n, until) for r, n in ts]
            row.update({m: sum(a[m] for a in acts) for m in MEASURES})
        rows.append(row)
    return pd.DataFrame(rows).set_index("case_id")


RANKINGS = {
    "cvss_only": {"cvss": 1},
    "net_reactions only": {"net_reactions": 1},
    "reactions only": {"reactions": 1},
    "comments only": {"comments": 1},
    "cvss + net_reactions": {"cvss": 1, "net_reactions": 1},
    "frozen + net_reactions (weight 1)": {**v2.FROZEN, "net_reactions": 1},
    "frozen (v1)": v2.FROZEN,
}


def main() -> None:
    guard.require_frozen()
    feats = collect()
    feats.to_csv(paths.data() / "reactions_features.csv")
    base = features.wide(pd.read_parquet(paths.data() / "features.parquet"))[
        ["cvss", "downloads_30d", "commits_90d", "days_since_release", "prior_advisories"]]
    raw = base.join(feats[MEASURES])
    r_dev, r_ho = labels.ratings("dev"), labels.ratings("heldout")
    rels = {"all 40": pd.concat([labels.relevance(r_dev), labels.relevance(r_ho)]), "held-out 26": labels.relevance(r_ho)}
    sp = lambda a, b: a.rank().corr(b.rank())

    has = feats.threads > 0
    print(f"cases with a linked thread: {has.sum()} of {len(feats)}; with any reaction in the window: "
          f"{(feats.reactions > 0).sum()}; with any comment: {(feats.comments > 0).sum()}")
    print(feats.loc[has, MEASURES].describe().loc[["mean", "50%", "max"]].round(1).to_string())
    rel = rels["all 40"]
    idx = feats.index[has].intersection(rel.index)
    print("Spearman (all cases with a thread): " + ", ".join(
        f"{m} with Priority {sp(raw.loc[idx, m], rel[idx]):+.2f} / with downloads {sp(raw.loc[idx, m], raw.loc[idx, 'downloads_30d']):+.2f}"
        for m in MEASURES))

    rows = []
    for split, rel in rels.items():
        norm = v2.normalized(raw.loc[rel.index])
        s = {k: v2.combine(norm, w).reindex(rel.index).rename_axis("case_id") for k, w in RANKINGS.items()}
        cv = v2.nd(s["cvss_only"], rel)
        print(f"\n== {split} (post-hoc; ties averaged) ==")
        for k, x in s.items():
            row = {"cases": split, "ranking": k, "ndcg@10": v2.nd(x, rel)}
            line = f"  {k:36} {row['ndcg@10']:.3f}"
            if k != "cvss_only":
                b = evaluate.bootstrap_diff(x, s["cvss_only"], rel, v2.K, v2.BOOT, ties="average")
                row.update({"minus_cvss": row["ndcg@10"] - cv, "ci_low": b["ci_low"], "ci_high": b["ci_high"]})
                line += f"  {row['minus_cvss']:+.3f} [{b['ci_low']:+.3f}, {b['ci_high']:+.3f}]"
            print(line)
            rows.append(row)
        rows.append({"cases": split, "ranking": "random (expected)", "ndcg@10": evaluate.random_ndcg(rel, v2.K)})
    pd.DataFrame(rows).to_csv(paths.data() / "reactions_results.csv", index=False)
    print(f"\n-> {paths.data()}/reactions_features.csv, reactions_results.csv")


if __name__ == "__main__":
    main()
