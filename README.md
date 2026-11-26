# FIM: Prioritizing Security Issues in Python Packages

**From Identification to Mitigation.** A CS 329M project by Adam Royal Johnson, Christina Farhat and Uzma Hamid.

AI tools now find security bugs in open-source code faster than volunteer maintainers can fix them. So someone has to decide **which bugs to fix first**. This project builds a transparent score that ranks vulnerabilities by combining six public signals, and tests whether that ranking agrees with expert judgment better than any single signal does, such as the CVSS severity score alone.

This README walks through how the repository works today, from raw data to the final result. You don't need to read code to follow it. Each step names the files involved, so technical readers can dive in.

| Looking for… | Go to |
| --- | --- |
| The original proposal: problem, hypothesis, related work, timeline | [docs/PROJECT_PROPOSAL.md](docs/PROJECT_PROPOSAL.md) |
| The work plan, phase by phase, with checkboxes | [docs/PLAN.md](docs/PLAN.md) |
| Why each design choice was made (Python, the six signals, the metrics…) | [docs/DECISIONS.md](docs/DECISIONS.md) |
| How outside reviewers rate cases | [docs/RUBRIC.md](docs/RUBRIC.md) |
| How to run it | [Run it](#run-it) |

---

## Contents

1. [The idea in one picture](#1-the-idea-in-one-picture)
2. [Where things stand](#2-where-things-stand)
3. [Repository map](#3-repository-map)
4. [Walkthrough, step by step](#4-walkthrough-step-by-step)
5. [How fairness is enforced](#5-how-fairness-is-enforced)
6. [Run it](#run-it)
7. [Glossary](#7-glossary)

---

## 1. The idea in one picture

```
  Public data sources                      Our pipeline                               People
  ───────────────────                      ────────────                               ──────
  OSV advisories  ─┐
  PyPI downloads  ─┤   ① pick ~40 past,    ② measure 6 signals    ③ combine into     Team reviews the
  deps.dev        ─┼─► already-fixed    ─► per case, as of the ─► one score and  ◄── case list (web page)
  GitHub history  ─┤   vulnerabilities     day it was disclosed   rank the cases
  OSSF Scorecard  ─┘                                                  │
                                                                      ▼
                                          ⑤ compare: does our  ◄── ④ two outside reviewers rate
                                          ranking match the         each case blind
                                          experts better than       (no scores shown)
                                          CVSS alone?
```

**The six signals**, each named for what it measures. Whether a high or a low value raises priority is recorded separately.

| Signal | What we measure | Raises priority when |
| --- | --- | --- |
| Severity | CVSS base score from the advisory | higher |
| Downloads / dependents | PyPI downloads in the 30 days before disclosure; packages that depend on it | higher |
| Maintainer activity | Commits in the 90 days before disclosure; days since the last release | fewer commits, older release |
| Security practices | Mean of four OpenSSF Scorecard checks | lower score |
| Vulnerability history | Earlier advisories for the same package | more |
| Community votes | Net up/down votes with explanations | higher |

---

## 2. Where things stand

*As of November 17, 2026. Details and checkboxes are in [docs/PLAN.md](docs/PLAN.md).*

| Phase | What it covers | Status |
| --- | --- | --- |
| 0. Setup | Repo, environment, data access, rubric | ✅ Code and data access done · ✅ Rubric drafted · ⬜ Reviewers not recruited |
| 1. Cases | Pick and freeze the case list | ✅ Team-reviewed and frozen: `data/cases.csv` (10 cases replaced, version ranges from the advisories) |
| 2. Signals | Collect every signal, as of disclosure | ✅ All signals collected for the frozen list, none missing · ⬜ Hand spot-check of 5 cases |
| 3. Labels and votes | Expert ratings and community votes | ✅ Blind reviewer packets built from the frozen list · ⬜ Pilot, ratings and votes not started |
| 4. Weights | Tune on development cases, then freeze | ✅ Code ready (`fim tune`) · ⬜ Waiting for development ratings |
| 5. Held-out evaluation | The final comparison | ✅ Code ready (`fim evaluate`, `fim stability`) · ⬜ Waiting for ratings |
| 6. Feed and write-up | Ranked page, report, slides | ✅ Ranked feed · ⬜ Report and slides |

**In short:** the software is complete and the case list is frozen. What's left is human work: collecting ratings and writing up.

**Current numbers (frozen list):**
- 40 cases from 33 projects, every signal present for every case.
- 14 development cases and 26 held-out cases.
- 12 cases chosen on purpose because their signals disagree.
- 55 automated tests, all passing.

---

## 3. Repository map

The repo has four layers: **configuration** (choices you can change without code), the **pipeline** (`fim/`), the **team tools** (`tools/`) and the **data** it produces.

```
cs329m-fim/
│
├── README.md                    ← you are here: how the repo works
├── pyproject.toml               Python package definition and dependencies
├── .gitignore                   keeps caches, sealed labels and built pages out of git
│
├── docs/                        ── READING MATERIAL ──
│   ├── PROJECT_PROPOSAL.md      the proposal: problem, hypothesis, related work, timeline
│   ├── PLAN.md                  phases, tasks, risks and open decisions (with checkboxes)
│   ├── DECISIONS.md             why each choice was made; answers the professor's questions
│   └── RUBRIC.md                the questions outside reviewers answer, and why
│
├── configs/                     ── CHOICES, NOT CODE ──
│   ├── weights.yaml             how much each signal counts; frozen before the final test
│   ├── weight_candidates.yaml   the 6 weight settings `fim tune` compares
│   └── settings.yaml            Scorecard checks used, "high priority" cutoff, top-k size
│
├── fim/                         ── THE PIPELINE (run as the `fim` command) ──
│   ├── cli.py                   every `fim …` command; start here to follow the flow
│   ├── signals.py               the list of signals and measures: names, sources, direction
│   │
│   ├── candidates.py            ① find usable advisories, draw a pool, pick conflict cases
│   ├── cases.py                 ① load and check the case list (no project in both splits)
│   │
│   ├── collect/                 ② one file per data source, each caching what it fetches
│   │   ├── osv.py                  advisories, CVSS score, disclosure date, earlier advisories
│   │   ├── downloads.py            PyPI downloads in the 30 days before disclosure (BigQuery)
│   │   ├── depsdev.py              number of dependent packages (deps.dev)
│   │   ├── github.py               commits before disclosure, from a local copy of the repo
│   │   ├── pypi.py                 release dates and source-repo links (PyPI)
│   │   └── scorecard.py            OpenSSF Scorecard security-practice checks
│   ├── http.py                  ② saves every web response under data/raw/ for reruns
│   ├── features.py              ② builds the feature table; rejects data from after disclosure
│   │
│   ├── score.py                 ③ rank-orders each signal to 0–1 and combines with the weights
│   ├── baselines.py             ③ the comparisons: CVSS only, reach only, votes only, minus-one-signal
│   ├── feed.py                  ③ writes the ranked HTML page (feed/index.html)
│   │
│   ├── labels.py                ④ reads reviewer ratings and votes
│   ├── guard.py                 ④ keeps held-out ratings locked until the weights are frozen
│   │
│   ├── evaluate.py              ⑤ nDCG@10, top-10 count, reviewer agreement, confidence intervals
│   ├── stability.py             ⑤ how much each case's rank moves when the weights shift a little
│   │
│   ├── paths.py                 where data/ and configs/ live
│   └── __init__.py, __main__.py package boilerplate (`python -m fim` works too)
│
├── tools/                       ── ONE-TIME TEAM STEPS (see tools/README.md) ──
│   ├── common/                  shared by both tools
│   │   ├── sources.py              advisory, package-description and CWE-name lookups
│   │   ├── markdown.js             turns advisory text into safe, readable HTML
│   │   └── page.py                 bakes data into a self-contained HTML page
│   ├── review/                  the team's hand review of the draft case list
│   │   ├── build.py, page.html     build the shared review page (hosted on claude.ai)
│   │   ├── apply.py                team decisions → data/cases.csv (freezes the list)
│   │   └── shared.py               case-list rules and the automatic checks
│   └── packets/                 blind rating packets for the two outside reviewers
│       ├── build.py, packet.html   one offline HTML packet per reviewer
│       ├── rubric.yaml             the questions and 1–5 anchors shown in the packet
│       ├── redact.py               removes CVSS, severity words and advisory IDs from the text
│       └── collect.py              returned sheets → data/labels/ (held-out sealed)
│
├── tests/                       55 automated checks; run with `pytest`
│   ├── test_score.py            normalizing, weighting, baselines, noun-only names
│   ├── test_evaluate.py         nDCG, kappa, bootstrap, comparison table
│   ├── test_guardrails.py       no leakage, sealed labels, project-disjoint splits
│   ├── test_views_stability.py  leakage-safe view, stability analysis, conflict draw
│   ├── test_packets.py          redaction, fix links, rating collection and routing
│   └── test_versions.py         affected ranges and fixed versions from advisories
│
├── data/                        ── PRODUCED BY THE PIPELINE ──
│   ├── candidates.csv           every usable PyPI advisory found in OSV (2,532)
│   ├── pool.csv                 the seeded pool of 80 the draft is chosen from
│   ├── cases.draft.csv          the 40-case draft under team review
│   ├── cases.csv                the frozen case list (created by tools/review/apply)
│   ├── features.parquet         every signal for every case, with source and date
│   ├── stability_*.csv, results_*.csv   outputs of `fim stability` and `fim evaluate`
│   ├── labels/                  ratings.csv (dev), sealed/ (held-out, locked), pilot/
│   ├── packets/                 built reviewer packets and their private key (git-ignored)
│   └── raw/                     cached API responses and repo copies (git-ignored, ~1 GB)
│
└── feed/index.html              the ranked list as a web page (built by `fim feed`)
```

---

## 4. Walkthrough, step by step

Each step says what happens in plain words, then which command and files do it.

### Step ① Choose the cases

We need real vulnerabilities that are **already fixed and public**, so nothing we do exposes a live bug. We also need enough variety to make the test meaningful.

1. **Find candidates.** `fim candidates` downloads every Python advisory in OSV and keeps those with a CVSS score, a fixed version, a GitHub repo and a trustworthy disclosure date (2018 to mid-2025). Advisories that describe the same bug under different IDs are merged. Result: 2,532 candidates in `data/candidates.csv`. *Code: `fim/candidates.py`, `fim/collect/osv.py`.*
2. **Draw a pool.** `fim select --n 80` picks 80 at random with a fixed seed, so the draw is repeatable, at most 2 per project. A case is skipped if the package wasn't on PyPI before the bug was disclosed, or if its repo has no Scorecard data. Result: `data/pool.csv`.
3. **Pick the final 40.** `fim stratify` keeps the 12 cases where severity disagrees most with the other signals, such as a CVSS 9.8 bug in a package almost nobody downloads, plus 28 random ones. It splits whole **projects** into development (about 1/3) and held-out (about 2/3), and never picks two advisories for the same package on the same day. Result: `data/cases.draft.csv`.
4. **Team review.** The team checks every case on a shared web page, keeping, replacing or dropping each one. Then `python -m tools.review.apply` writes the frozen `data/cases.csv`. *Code: `tools/review/`.*

### Step ② Measure the signals

For each case, `fim features` collects every signal as it was on the day the bug was disclosed: downloads in the 30 days before, commits in the 90 days before, earlier advisories before that date. Each value is saved with its source and date. If any data is dated after disclosure, the build stops. Two sources only offer today's numbers (dependents and Scorecard). Those are marked as snapshots, kept out of the headline experiment, and shown with a flag. Result: `data/features.parquet`. *Code: `fim/features.py` and one fetcher per source in `fim/collect/`.*

### Step ③ Score and rank

`fim/score.py` turns each measure into a 0–1 value by **rank order** among the cases. 1 means "highest priority on this signal", and it's flipped where a lower value means more risk, such as fewer commits. Then it takes a weighted sum using `configs/weights.yaml`. Ranks stop a few giant download counts from swamping everything else. The score is computed two ways:

- **Primary (headline):** only signals measured exactly as of disclosure: severity, downloads, maintainer activity and history.
- **Full:** also adds dependents, Scorecard and votes, which carry hindsight. Reported separately.

`fim feed` turns the result into a ranked web page (`feed/index.html`), showing how much each signal contributed to each case's score.

### Step ④ Get expert judgments

Two outside reviewers, who didn't build the prototype, rate every case using the rubric in `docs/RUBRIC.md`. Their main answer is a 1–5 **Priority**: how urgently would you fix this?

- **Packets.** `python -m tools.packets.build` gives each reviewer an offline HTML packet. Cases appear in a random order under neutral codes, and CVSS scores, severity words, advisory IDs and every one of our signals are removed, so reviewers judge from the technical content alone. *Code: `tools/packets/`.*
- **Pilot first.** Reviewers rate 5 cases first, to fix unclear wording. Those ratings are then thrown away.
- **Collecting.** `python -m tools.packets.collect` files the returned sheets. Development ratings go to `data/labels/ratings.csv`; held-out ratings go to `data/labels/sealed/`, which stays locked.

### Step ⑤ Tune, freeze, test

1. **Tune on development cases only.** `fim tune` tries the six weight settings in `configs/weight_candidates.yaml` and keeps the one that best matches the reviewers. Equal weights win ties.
2. **Freeze.** Commit `configs/weights.yaml` and tag it `weights-frozen` in git. From then on the weights can't change without the code noticing.
3. **Test on held-out cases.** `fim evaluate --split heldout` opens the sealed ratings and compares the combined score with CVSS alone, reach alone, votes alone, random order, and the score with each signal removed in turn. It reports **nDCG@10** (are the important cases near the top?), how many high-priority cases land in the top 10, agreement between the two reviewers, and 95% confidence intervals. *Code: `fim/evaluate.py`, `fim/baselines.py`.*
4. **Check stability.** `fim stability` nudges every weight by up to ±25%, 1,000 times, and flags cases whose place in the top 10 depends on the exact weights. *Code: `fim/stability.py`.*

A result where a single signal does just as well is still a valid finding, and the write-up reports it either way.

---

## 5. How fairness is enforced

These rules protect the result, and code enforces each one, so nobody has to remember them.

| Rule | Why it matters | Where it's enforced |
| --- | --- | --- |
| No data from after the disclosure date | Hindsight would make the score look smarter than it could have been | `fim/features.py` stops the build; `tests/test_guardrails.py` |
| Development and held-out cases come from different projects | Otherwise a project's numbers leak from practice into the test | `fim/cases.py`, `tools/review/shared.py` |
| Held-out ratings stay locked until the weights are frozen | Otherwise we could tune the weights to the test answers | `fim/guard.py` (needs the `weights-frozen` git tag) |
| Reviewers never see our scores, CVSS or any signal | Otherwise agreement would only show they copied our inputs | `tools/packets/redact.py`, packet contents |
| Snapshot signals and votes stay out of the headline result | They contain information from after disclosure | `fim/signals.py` (`VIEWS`), `fim evaluate` |
| Few weight settings, equal weights on ties | Limits overfitting to about 14 development cases | `configs/weight_candidates.yaml`, `fim tune` |

---

## Run it

**Setup (once).** You need Python 3.10+ and [uv](https://docs.astral.sh/uv/).

```bash
cd cs329m-fim
uv venv .venv && uv pip install -p .venv -e ".[dev,bigquery]"
source .venv/bin/activate
pytest                                     # 55 checks should pass
```

Download counts come from Google BigQuery's free tier: `gcloud auth application-default login`, then `export FIM_BQ_PROJECT=<your project id>`. Without it, put counts in `data/labels/downloads_manual.csv`. Setting `GITHUB_TOKEN` avoids rate limits.

**The whole flow**, in order:

```bash
# ① cases
fim candidates                              # OSV advisories -> data/candidates.csv
fim select --n 80 --out pool.csv            # seeded pool of 80
fim --cases data/pool.csv features          # signals for the pool
fim --cases data/pool.csv stratify          # 12 conflict + 28 representative -> data/cases.draft.csv
python -m tools.review.build                # team review page (then publish and share)
python -m tools.review.apply                # team decisions -> data/cases.csv (frozen)

# ② ③ signals, score, ranked page
fim run                                     # features + feed/index.html
fim stability --split dev                   # rank stability under weight changes

# ④ expert ratings
python -m tools.packets.build --reviewers R1 R2 --round pilot   # pilot packets
python -m tools.packets.collect --round pilot <sheets>          # pilot ratings (discarded later)
python -m tools.packets.build --reviewers R1 R2                 # full packets
python -m tools.packets.collect <sheets>                        # dev + sealed held-out ratings

# ⑤ tune, freeze, test
fim tune                                    # weights from dev ratings -> configs/weights.yaml
git commit configs/weights.yaml -m "Freeze weights" && git tag weights-frozen
fim evaluate --split heldout                # the final comparison, primary and full
```

Every `fim` command takes `--cases <file>` to run on another case list (for example the draft). `fim --help` lists them all.

---

## 7. Glossary

| Term | Meaning |
| --- | --- |
| **Vulnerability / advisory** | A security bug, and the public notice describing it |
| **PyPI** | The Python Package Index, where Python libraries are published |
| **OSV** | Google's open database of vulnerabilities in open-source packages |
| **CVE, GHSA, PYSEC** | ID numbers for the same advisory in different databases |
| **CVSS** | The standard 0–10 severity score. It's our main comparison: does combining signals beat it? |
| **CWE** | A catalogue of weakness types, e.g. "Cross-site Scripting" |
| **Disclosure date** | The day the bug became public. Every signal is measured as of this day |
| **deps.dev** | Google's service that counts which packages depend on which |
| **OpenSSF Scorecard** | Automated checks of a project's security habits (code review, branch protection…) |
| **Development vs. held-out** | Practice cases used to choose the weights, and test cases opened once, at the end |
| **Conflict case** | A case whose signals disagree, e.g. severe but little used |
| **Primary vs. full** | The headline score with leakage-safe signals only, and the version that adds hindsight-prone ones |
| **Baseline** | A simple ranking to beat, e.g. CVSS alone |
| **Ablation** | The score with one signal group removed, showing what that group adds |
| **nDCG@10** | 0–1 measure of how well the top 10 of a ranking matches the experts' priorities; 1 is perfect |
| **Cohen's kappa** | How much the two reviewers agree beyond chance; 1 is perfect agreement |
| **Bootstrap interval** | A range showing how much a result could vary with a different sample of cases |
| **Pilot** | A 5-case trial run of the rubric, thrown away afterwards |
