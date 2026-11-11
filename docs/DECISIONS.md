# Design Decisions and Rationale

This file records why the project is built the way it is. It answers the questions raised in Prof. Goju's proposal feedback and gives reviewers the reasoning behind each choice, not just the choice. Each entry states the decision, the reasons and the alternatives we rejected.

## 1. Signals are named as nouns and rank-ordered

**Decision.** Each signal is named by what it measures, with no adjective: *severity*, *downloads / dependents*, *maintainer activity*, *security practices*, *vulnerability history* and *community votes*. Whether a higher or lower value raises priority is recorded separately, as each measure's `direction` in [fim/signals.py](../fim/signals.py). The default normalization rank-orders each measure's values across cases and rescales the ranks to 0–1. The combined score is then a weighted rank aggregation.

**Why.** Prof. Goju pointed out that names like "higher severity" or "less maintainer activity" mix the measurement with an assumption about its effect. Keeping the noun separate from the direction makes the assumption explicit and easy to test. An ablation can flip or drop a direction without renaming anything. Rank-ordering also suits the data:

- Download and dependent counts are heavy-tailed: a few packages have orders of magnitude more than the rest. Ranks make one extreme value count as "first", not as a huge number that drowns out the other signals.
- Ranks put measures with different units (CVSS points, days, commits) on the same scale without picking a log base or clipping rule.
- Ranks are easy to explain on the feed: "this package is in the top 10% of cases for downloads".

**Alternative kept.** The original proposal used log scaling and min-max rescaling. It is still implemented as `normalization: minmax`, and `fim tune` compares the two on development cases only. This lets the data choose between them without touching held-out cases.

## 2. Why Python (PyPI) is the target ecosystem

**Decision.** Every case is a vulnerability in a PyPI package.

**Why.**

1. **Historical reach is measurable.** PyPI publishes every download as a row in a public BigQuery dataset, so we can count downloads in the 30 days *before* each disclosure. Few ecosystems offer download history at this granularity, and the as-of-disclosure rule depends on it.
2. **Verified cases exist.** PyVul [13] provides 1,157 developer-verified Python vulnerabilities, and OSV merges PyPA (PYSEC) and GitHub (GHSA) advisories for PyPI. This gives a large, checked pool to draw cases from.
3. **Comparable signals.** Download counts and dependency structure differ across ecosystems. npm, for example, has many tiny packages and different install patterns. Mixing ecosystems would make "reach" mean different things for different cases. One ecosystem keeps every signal comparable.
4. **Relevance to AI-found bugs.** Much of the AI and ML stack is distributed on PyPI, as packages like `ray` and `llama-index` in our draft case list show, so this is where the volume of AI-discovered issues is growing.
5. **Prior work leaves a gap.** Zimmermann et al. [12] studied npm in depth, so studying PyPI adds a different data point instead of repeating one.

**Why Python is also the implementation language.** Python has mature clients for every source we use (BigQuery, REST APIs, CVSS parsing) and the data tools the evaluation needs (pandas, numpy). It also matches the code the cases come from, so the team can read each fix. The pipeline is a batch job over about 40 cases, so performance does not drive the choice.

**Cost.** Results may not generalize to other ecosystems. We state this as a limitation.

## 3. How the six signals were chosen

**Decision.** We use severity, downloads / dependents, maintainer activity, security practices, vulnerability history and community votes.

**Selection criteria.** A signal is included only if it meets all four:

1. **Public and free** for any PyPI package, so the method works for volunteer maintainers.
2. **Measurable as of disclosure**, or clearly flagged when only a later snapshot exists.
3. **Covers a distinct part of priority** that no other included signal already covers.
4. **Explainable** to a maintainer in one sentence on the feed.

**Each signal answers a different triage question.**

| Signal | Question it answers | Grounding |
| --- | --- | --- |
| Severity | How bad is the bug if exploited? | CVSS [9], the industry default and our main baseline |
| Downloads / dependents | How many people are exposed? | Criticality Score [6] uses dependents and usage; Zimmermann et al. [12] show that reach concentrates in a few packages |
| Maintainer activity | Will anyone ship a fix soon? | Criticality Score [6] uses commit frequency and release recency; unmaintained packages stay exposed for years [12] |
| Security practices | Is the project likely to catch and contain problems? | OpenSSF Scorecard [7] |
| Vulnerability history | Is this package a repeated target with a large attack surface? | OSV [4] advisory records |
| Community votes | What context do humans see that the metrics miss? | The community layer this project tests |

Together these cover the main factors in established frameworks: impact (CVSS), exposure (SSVC [11]) and project health (Criticality Score, Scorecard).

**Considered and left out.**

| Candidate | Reason it is not a core signal |
| --- | --- |
| EPSS [10] | Daily scores only exist from 2021, so older cases cannot be measured as of disclosure. It is also a trained model, not a transparent signal. Kept as a stretch comparator. |
| CISA KEV | Lists very few PyPI vulnerabilities, so it is nearly always empty. |
| GitHub stars | Overlaps with downloads and is easy to inflate. |
| Public exploit availability | Sparse for Python packages and hard to date. |
| LLM judgments | Not transparent or reproducible as a score input. Kept as an optional summary layer only. |

The ablations test the selection directly: each group is removed in turn on held-out cases. A signal whose removal does not hurt the ranking is reported as such.

## 4. Case list

| Decision | Reason |
| --- | --- |
| 40 cases, up to 2 per project (at most 3), across 20 or more projects | Labeling is the slowest step: two reviewers rate every case on three dimensions. 40 cases fit the review budget and leave roughly 27 held-out cases, enough for nDCG@10 with bootstrap intervals. Capping cases per project keeps one project from dominating. |
| Split by project, about a third to development | If the same project appeared in both splits, its signals (downloads, Scorecard, history) would leak from development into held-out cases. |
| Disclosure dates from 2018 to mid-2025 | Git history and download data are reliable from 2018. Cases from mid-2025 or earlier have settled fixes and advisories. |
| Drop backfilled advisories | Some old CVEs were first published in OSV or NVD years later. For example, CVE-2013-1895 is recorded as published in 2020. Their recorded disclosure date is wrong, and the as-of rule depends on it. |
| Disclosure date = earliest of OSV `published` and NVD publication | The earliest public date best reflects when triage would begin. |
| **12 of 40 cases chosen for signal conflict, 28 representative** | A random draw can make every method look good: anyone ranks an obvious critical above an obvious minor. We draw a pool of 80 cases, collect their signals, and pick the 12 whose severity disagrees most with reach, maintainer activity or history, measured on leakage-safe signals only. The other 28 are random, so results still describe typical cases. Both groups are split across development and held-out, and each case's `stratum` is kept for per-group analysis. Conflict is computed from signals, never from labels. |
| Seeded draw (`fim select --seed 329`), then reviewed by hand | Reproducible and free of cherry-picking. The Research workstream can still replace unsuitable cases, such as ones whose repository moved, before freezing the list. |

## 5. Measurement

| Decision | Reason |
| --- | --- |
| CVSS v3 preferred over v4, then v2 | v3 is the version most historical advisories carry, so scores are comparable across cases. |
| Downloads in the 30 days before disclosure | Reflects exposure at the moment of triage, not after the news spread. |
| Dependents of the package's default version (current snapshot, flagged) | deps.dev counts a version's dependents only when their requirements currently resolve to it. An old, pre-disclosure version of an active package therefore shows almost none; in a trial run llama-index showed 0. That measures how outdated the version is, not reach. |
| Draw only cases whose repo has OpenSSF Scorecard data | In the first draw, 15 of 40 repos were not in the public Scorecard dataset, so security practices would have been missing for over a third of cases. Requiring it means every case has all six signals. **Tradeoff:** Scorecard covers mainly widely used repos, so the sample leans toward more popular projects. We state this in the report. |
| Drop cases whose package had no PyPI release before disclosure | Some advisories are attached to Python packages published after the bug, for example a C-library CVE mapped onto later bindings. Their signals do not describe the situation at disclosure. |
| Commits in the 90 days before disclosure, from a blobless clone | Long enough to smooth over quiet weeks. A local clone avoids API rate limits and is exact for any date. |
| Scorecard checks: Code-Review, Security-Policy, Branch-Protection, Token-Permissions | These describe practices that catch or contain bugs. `Maintained` is excluded because it duplicates maintainer activity. Checks that are rare in small projects, such as Fuzzing and CII-Best-Practices, are excluded so they do not just measure project size. |
| Earlier advisories deduplicated across GHSA, PYSEC and CVE aliases | One bug often has three records, and it should count once. |

## 6. Scoring and weights

| Decision | Reason |
| --- | --- |
| Weights set per signal group and split equally within the group | Six knobs instead of eight lowers the risk of overfitting about 13 development cases. |
| Missing values: redistribute the weight over the case's available measures (default) | Treats a missing value as unknown rather than average. The median fill is still available in `weights.yaml`. |
| Only six hand-picked candidate settings in `fim tune` | Every extra setting is another chance to fit noise in the development set. |
| Weights frozen under the `weights-frozen` git tag, enforced in code | Held-out ratings and votes cannot be loaded until the tag exists and `weights.yaml` matches it ([fim/guard.py](../fim/guard.py)). |

## 7. Evaluation

| Decision | Reason |
| --- | --- |
| **Two experiments: primary (leakage-safe) and full** | The headline result uses only measures taken exactly as of disclosure: CVSS, downloads, commits, days since last release and earlier advisories. Dependents and Scorecard are current snapshots, and votes are collected today, so all three carry hindsight. They appear only in the "full" experiment, reported separately. Weights are tuned on the primary view. In the primary view, reach is downloads only and the votes-only baseline does not apply. |
| Relevance = reviewers' holistic **Priority** rating, not a mix of measurement-like dimensions | If reviewers rated "breadth" from download counts, agreement with our model would be by construction. Reviewers judge urgency from the advisory without seeing CVSS or any of our signals. See [docs/RUBRIC.md](RUBRIC.md). |
| Ranking stability analysis | Each group weight is multiplied by Uniform(0.75, 1.25) in 1,000 runs. We report how often each case stays in the top 10, and flag cases that land there in 20–80% of runs as unstable. The range is frozen with the weights, and the analysis uses no labels. |
| nDCG@10 as the primary metric | Maintainers work from the top of the list. nDCG rewards putting the most important issues first and uses graded, not binary, relevance. |
| Linear gain, relevance − 1 | Ratings are a 1–5 scale. A case rated 1 should add nothing. The exponential gain common in web search would give a few 5s too much weight with this few cases. |
| High priority = combined rating ≥ 4 | Corresponds to "high" or above on the rubric. Used only for the secondary top-10 count. |
| Paired bootstrap intervals over cases | With about 27 held-out cases, intervals communicate uncertainty more honestly than p-values. |
| Random ordering as a floor | Shows how much of any nDCG value comes from chance. |

## Still open

- Rubric wording and reviewer recruitment (Evaluation workstream).
- Who votes, and the minimum votes per case.
- Whether to grow to 60 cases if labeling goes faster than expected.
