# Reviewer Packets

Blind rating packets for the two outside reviewers, and the script that files their returned ratings. The rubric and the reasons behind it are in the [report](../../docs/REPORT.md), Section 7 and Appendix A.

| File | What it does |
| --- | --- |
| `build.py` | Writes one self-contained HTML packet per reviewer, plus the private code key |
| `packet.html` | The packet template: rubric, cases in that reviewer's order, a rating form that autosaves and downloads a CSV |
| `rubric.yaml` | The questions and 1–5 anchors shown in the packet (Appendix A of `docs/REPORT.md` reproduces it) |
| `redact.py` | Takes severity statements, advisory IDs and score-showing links out of the advisory text |
| `collect.py` | Files returned sheets into `data/labels/`, routing held-out cases into the sealed folder |

## What reviewers see, and what they don't

| In the packet | Left out |
| --- | --- |
| A neutral case code (e.g. `K7Q2`) | Case IDs, CVE, GHSA and OSV IDs (any of them leads to the CVSS score) |
| Package name and its one-line PyPI description | CVSS score, vector and severity label, also when stated in the advisory text |
| Disclosure date, affected and fixed versions | Downloads, dependents, stars, Scorecard, commits, earlier advisories |
| Weakness type (CWE name) | Links to NVD, GitHub advisories, OSV, Snyk and other score-showing sites |
| The advisory title and text, formatted | Community votes, our scores and ranks, the case's split or group |
| Links to the fix commit or pull request | |

Removed text shows as `[severity removed]`, `[ID removed]` or `[link removed]`, so reviewers know something was taken out. Each reviewer gets the cases in a different random order.

## Steps

All commands run from the repo root.

**1. Pilot (5 development cases, the same for both reviewers)**

```bash
.venv/bin/python -m tools.packets.build --reviewers R1 R2 --round pilot
```

Send `data/packets/pilot/R1/` to reviewer 1 and `data/packets/pilot/R2/` to reviewer 2. When the sheets come back:

```bash
.venv/bin/python -m tools.packets.collect --round pilot ratings_R1_pilot.csv ratings_R2_pilot.csv
```

Pilot ratings go to `data/labels/pilot/ratings.csv`, and the pipeline never reads them. Compare the two reviewers, fix unclear anchors in `rubric.yaml`, then freeze the rubric.

**2. Full round (every case in the frozen `data/cases.csv`)**

```bash
.venv/bin/python -m tools.packets.build --reviewers R1 R2
# ...reviewers rate and send back ratings_R1_full.csv, ratings_R2_full.csv...
.venv/bin/python -m tools.packets.collect ratings_R1_full.csv ratings_R2_full.csv
```

Development ratings go to `data/labels/ratings.csv`, ready for `fim tune`. Held-out ratings go to `data/labels/sealed/ratings.csv`, which the code refuses to read until the weights are frozen. The collector never prints held-out values.

## Rules

- Use pseudonyms (`R1`, `R2`) for reviewer IDs, never names.
- Send each reviewer **only their own folder**. Never send `key.csv`: it maps codes back to cases and splits.
- `data/packets/` is git-ignored. It is rebuilt exactly from the case list and `--seed`.
- To preview packets before the case list is frozen, add `--cases data/cases.draft.csv`. Rebuild once `data/cases.csv` exists, since the codes depend on the case list.
- The collector rejects a sheet with an out-of-range value, an unknown code, ratings without a Priority, or a case rated twice. Collecting a reviewer again replaces their earlier rows.
