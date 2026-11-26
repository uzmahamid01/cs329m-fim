# FIM Project Plan: Prioritizing Security Issues in Python Packages

Last updated: Oct 20, 2026 · Shared doc: https://claude.ai/artifact/1gq2KKRtxWFk6bHa8i9SjG

## Objective

We answer one question: **does a transparent score that combines public signals rank Python vulnerabilities for fixing better than any single signal alone?** Everything in this plan exists to produce a fair, held-out answer to that question as fast as possible. A null result, where one signal matches the combination, counts as a valid answer.

**Hypothesis.** Combining severity, project reach, maintainer activity, security practices, vulnerability history and community votes ranks issues closer to expert judgment than CVSS alone, reach alone or votes alone.

**Done means all four of these exist:**

1. A working pipeline that turns a case list into a ranked feed, reproducible from one command.
2. Written feature definitions: source, as-of rule, normalization and direction for every signal.
3. A held-out comparison against three baselines, with ablations, nDCG@10 and confidence intervals.
4. A final report and demo.

**Guardrails that protect the result.** We never cut these to save time:

- Weights are tuned on development cases only and frozen before anyone looks at held-out results.
- Reviewers who rate cases never see scores, rankings or votes.
- Every feature is measured as of the disclosure date, or flagged when that is impossible.
- Development and held-out cases come from different projects.

## Scope

We build the smallest version that answers the question first, then add stretch items only if time remains after the held-out comparison.

| Area | Minimum viable (must ship) | Stretch (only after results) |
| --- | --- | --- |
| Cases | 40 historical PyPI vulnerabilities across 20+ projects | Up to 60 cases across 30 projects |
| Signals | Severity, reach, maintainer activity, Scorecard checks, history, votes | EPSS as an extra comparator |
| Scoring | Weighted sum of 0–1 features, one frozen weight setting | Sensitivity analysis over nearby weights |
| Feed | Static ranked page with each item's evidence and missing-value flags | Interactive voting page with explanations |
| Votes | Collected through a simple form, linked by case ID | Votes collected inside the feed |
| Evaluation | 3 baselines, signal-group ablations, nDCG@10, top-10 count, reviewer agreement | Per-signal error analysis on every disagreement |
| LLM | None | Open-weight model summaries, checked against sources |

**Out of scope:** unfixed or live vulnerabilities, unverified concerns in the evaluation, ecosystems other than PyPI, a full Reddit-style platform and any automated patching.

## Architecture

The system is a batch pipeline: a frozen case list goes in, cached raw signals are turned into one feature table, and the same table feeds both the ranked page and the evaluation harness.

```
 OSV / GHSA   PyPI BigQuery   deps.dev   GitHub clone   Scorecard   Vote form
     │              │             │            │             │           │
     └──────────────┴─────────────┴─────┬──────┴─────────────┴───────────┘
                                        ▼
                         Fetchers with raw cache
                         (fim/collect, cached in data/raw)
                                        ▼
                              Feature table
                   (as of disclosure, missing values flagged)
                                        ▼
                           Normalize and score          Blind reviewer ratings
                    (log scale, 0–1, frozen weights)         (data/labels)
                                        │                         │
                         ┌──────────────┴──────────┐              │
                         ▼                         ▼              │
                    Ranked feed           Evaluation harness ◄────┘
                (evidence per item)    (vs 3 baselines, ablations)
```

Votes enter as a feature. Reviewer ratings never touch the score; only the evaluation harness reads them.

### How each signal is measured as of disclosure

Signals are named as nouns, following Prof. Goju's feedback. Direction is a separate column, defined once in `fim/signals.py`.

| Signal | Raw measure | Fetcher | Historical as-of? | Direction |
| --- | --- | --- | --- | --- |
| Severity | CVSS base score | OSV / GHSA API | Yes, fixed in advisory | Higher raises priority |
| Downloads / dependents | PyPI downloads, 30 days before disclosure | PyPI BigQuery dataset | Yes | Higher raises priority |
| Downloads / dependents | Number of dependent packages | deps.dev API | No, current snapshot only; flag it | Higher raises priority |
| Maintainer activity | Commits in the 90 days before disclosure | Local git clone, `git log` | Yes | Lower raises priority |
| Maintainer activity | Days since last release | PyPI JSON API upload times | Yes | Higher raises priority |
| Security practices | Mean of Code-Review, Security-Policy, Branch-Protection, Token-Permissions | OpenSSF Scorecard | Partly; use nearest snapshot and flag | Lower raises priority |
| Vulnerability history | Earlier advisories for the package | OSV query, filtered by date | Yes | More raises priority |
| Community votes | Net votes with explanations | Vote form export | Collected now, so hindsight applies | Higher raises priority |

### Scoring

By default each measure's values are rank-ordered across cases, with ties sharing the average rank. Ranks are rescaled to 0–1 and inverted when lower values raise priority. The alternative is the original rule: log-scale counts, then min–max rescale to 0–1. `fim tune` picks between them on development cases only. Weights are set per signal group and split equally across the group's measures. The score is a weighted sum over available features:

```math
\text{score}(c) = \sum_{i} w_i \, x_i(c), \qquad \sum_i w_i = 1
```

A missing feature is flagged on the ranked item. By default its weight is redistributed over the case's available measures. A median fill is available as a config option. The rationale for every choice is in [docs/DECISIONS.md](DECISIONS.md).

### Repository layout

```
cs329m-fim/
  data/
    cases.csv          # frozen case list with split column
    raw/               # cached API responses, never edited by hand
    features.parquet   # one row per case and feature
    labels/            # reviewer ratings and votes
  fim/
    collect/           # osv.py, pypi.py, depsdev.py, github.py, scorecard.py
    features.py        # as-of rules and normalization
    score.py           # weighted sum, missing-value handling
    baselines.py       # CVSS-only, reach-only, votes-only
    evaluate.py        # nDCG@10, top-10 count, agreement, bootstrap
  configs/weights.yaml # frozen weights, tagged in git
  feed/                # static ranked page
  tests/
```

### Data model

- **Case:** case ID, OSV ID, CVE, package, repo URL, disclosure date, affected and fixed versions, project group, split.
- **Feature:** case ID, feature name, raw value, normalized value, as-of date, source, missing flag.
- **Rating:** case ID, reviewer, impact, breadth, urgency, notes.
- **Vote:** case ID, voter, vote, explanation.

## Workstreams and tasks

Work runs in six phases, each ending in a gate that the next phase depends on. Leads follow the README roles: Research and Evaluation are shared by Adam, Christina and Uzma, and Uzma leads the Prototype.

### Phase 0: Setup

- [ ] Settle the open decisions at the end of this doc (all)
- [x] Scaffold the repo layout, Python environment and test runner (Prototype)
- [ ] Get a GitHub token, a BigQuery project for PyPI data and confirm deps.dev and OSV access (Prototype)
- [ ] Draft the reviewer rubric and recruit two blind reviewers (Evaluation)

### Phase 1: Cases

Gate: `cases.csv` frozen with a split column.

- [x] Pull candidate PyPI advisories from OSV that have a CVSS score, a fix and a GitHub repo (`fim candidates`: 2,532 candidates across 700 projects). PyVul cross-check still to do. (Research)
- [x] Select 40–60 cases across 20–30 projects, avoiding more than 3 cases per project. Frozen Nov 17: 40 cases across 33 projects in `data/cases.csv`. The team review replaced 10 cases, and affected ranges and fixed versions now come from the advisories, every branch included. (Research)
- [x] Assign about a third of projects to development and the rest to held-out, split by project. Done in `fim select` and enforced by `cases.validate`. (Evaluation)
- [x] Build one evidence packet per case for reviewers: advisory text, affected versions and fix, without scores. Done in `tools/packets/`: one blind HTML packet per reviewer, with severity, advisory IDs and score-showing links removed. Rebuild after `data/cases.csv` is frozen. (Research)

### Phase 2: Signals pipeline

Gate: `features.parquet` complete, with every missing value flagged.

- [x] Write one fetcher per source, each caching raw responses to `data/raw/` (Prototype). Downloads still need a BigQuery project.
- [x] Enforce the as-of-disclosure rule in `features.py`, with a test that fails on any post-disclosure data (Prototype)
- [x] Implement normalization (rank and log/min-max), inversion and the three single-signal baselines (Prototype)
- [ ] Spot-check 5 cases by hand against the source websites (Research)

### Phase 3: Development labels and votes

Runs in parallel with Phase 2. Gate: development ratings and votes in `data/labels/`.

- [ ] Pilot the rubric on 5 development cases and revise unclear definitions (Evaluation)
- [ ] Collect both reviewers' ratings for all development cases (Evaluation)
- [ ] Collect votes with explanations for development cases, then ratings and votes for held-out cases, kept sealed until weights freeze (Research)

### Phase 4: Weights

Gate: `weights.yaml` committed and tagged `weights-frozen` in git.

- [ ] Score development cases under a small set of weight settings (Prototype)
- [ ] Keep the setting with the best nDCG@10 against development ratings, then freeze and tag it (Prototype, Evaluation)

### Phase 5: Held-out evaluation

Gate: results table with confidence intervals.

- [ ] Open the sealed held-out ratings and votes collected in Phase 3 (Evaluation, Research)
- [ ] Run the combined score, the three baselines and one ablation per signal group (Prototype)
- [ ] Compute nDCG@10, high-priority count in top 10, reviewer agreement and bootstrap intervals (Evaluation)
- [ ] Review every case where the combined score and reviewers disagree most (all)

### Phase 6: Feed and write-up

The feed can be built any time after Phase 2.

- [ ] Publish the static ranked feed with evidence and missing-value flags (Prototype)
- [ ] Write the report and slides (all)
- [ ] Stretch: LLM evidence summaries, interactive voting, EPSS comparison

## Evaluation protocol

The headline result is nDCG@10 of the combined score against blind reviewer ratings on held-out cases, compared with each single-signal baseline.

| Element | Plan |
| --- | --- |
| Split | About a third of projects for development, the rest held out; no project appears in both |
| Ground truth | Two blind reviewers rate each case with [docs/RUBRIC.md](RUBRIC.md) (proposed): an overall Priority score plus impact, exploitability and exposure as supporting dimensions. Packets hide CVSS and every other signal. |
| Graded relevance | Mean of the two reviewers' Priority scores (1–5); high priority = 4 or more |
| Experiments | Primary: leakage-safe signals only (headline). Full: adds snapshot dependents, Scorecard and votes, reported separately |
| Robustness | Ranking stability under ±25% weight changes; cases in the top 10 in 20–80% of runs are flagged unstable |
| Case strata | 12 conflict cases (severity disagrees with other signals) + 28 representative, both in each split |
| Compared rankings | Combined score; CVSS only; reach only; votes only; random as a floor |
| Ablations | Combined score with each signal group removed in turn |
| Primary metric | nDCG@10 |
| Secondary metrics | High-priority cases in the top 10; reviewer agreement (weighted Cohen's kappa) |
| Uncertainty | Bootstrap over held-out cases for paired differences against each baseline |
| Weight search | A few hand-picked settings on development cases only, best one frozen before held-out ratings are opened |

**What we report either way.** If the combination wins, we show which signal groups carry the gain. If a single signal matches it, we report that as the finding. With roughly 25–40 held-out cases, we present results as exploratory and lean on the intervals rather than p-values.

**Known biases to state in the report:** votes on past cases carry hindsight, deps.dev dependents are a current snapshot, and results may not generalize beyond Python.

## Critical path

Human labeling, not code, is the slowest step, so reviewers and voters start the moment cases freeze. The signals pipeline and the feed run beside them.

```
                           Setup (Phase 0)
                                 ▼
                     Cases frozen (Phase 1 gate)
                                 │
          ┌──────────────────────┼──────────────────────┐
          ▼                      ▼                      ▼
  Signals pipeline     Dev ratings and votes   Held-out ratings, votes
     (Phase 2)              (Phase 3)          (collected now, sealed)
     │       │                   │                      │
     ▼       └────────►  ┌───────┘                      │
 Ranked feed             ▼                              │ opened after
 (off the        ** Freeze weights **                   │ freeze
 critical path)    (Phase 4 gate, git tag)              │
     │                   ▼                              │
     │            Held-out results  ◄───────────────────┘
     │       (Phase 5: baselines, ablations)
     │                   ▼
     └──────────► Report and demo (Phase 6)
```

Rating held-out cases early saves a whole labeling round. The ratings stay sealed until the weights are tagged in git, so the guardrail still holds.

## Risks and mitigations

The biggest risks to finishing quickly are slow human labeling and signals that cannot be measured as of disclosure.

| Risk | Effect on the result | Mitigation |
| --- | --- | --- |
| Reviewers are slow or unavailable | Blocks weight freeze and held-out results | Recruit in Phase 0; send evidence packets as soon as cases freeze |
| Low reviewer agreement | Noisy ground truth | Pilot the rubric on 5 cases and fix definitions before full rating |
| Too few votes per case | Votes baseline is weak | Set a minimum votes per case; report the baseline as limited if missed |
| Historical data missing (Scorecard, dependents) | Hindsight leaks into features | Use nearest earlier snapshot, flag it, and run an ablation without it |
| Post-disclosure data slips in | Inflated scores | Test in `features.py` that rejects any timestamp after disclosure |
| BigQuery or GitHub limits | Pipeline stalls | Query only case packages and date windows; cache everything; clone repos locally |
| Weights overfit to few development cases | Held-out gain disappears | Try only a few coarse settings; freeze and tag before held-out |
| Small sample | Inconclusive comparison | Bootstrap intervals; frame as exploratory; report a null result honestly |

## Open decisions to settle now

These decisions block Phase 0, so the team should settle them in one meeting.

- [ ] Rubric scale (1–3 or 1–5) and how impact, breadth and urgency combine into one relevance grade: lets do 1-5
- [ ] Threshold for counting a case as "high priority": recs
- [ ] Who the two blind reviewers are; prototype builders should not rate 
- [ ] Who votes, how many voters per case and how votes are collected 
- [ ] Which Scorecard checks to use beyond Code-Review and Security-Policy. Proposed: add Branch-Protection and Token-Permissions (`configs/settings.yaml`). Resolved the coverage gap: `fim select` now draws only cases whose repo has Scorecard data, which leans the sample toward popular projects (see DECISIONS.md).
- [ ] Missing values: fill with the median or redistribute that feature's weight. Proposed: redistribute (default in `weights.yaml`).
- [ ] Final case count: 40 or 60. Proposed: 40.
- [ ] Feed technology: static HTML or a small Streamlit app. Built as static HTML (`fim feed`).
- [ ] For the stretch goal, which open-weight model writes summaries
