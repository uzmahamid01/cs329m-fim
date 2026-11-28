# Results

**Status: final held-out run, November 26, 2026.** The weights were tuned on the 14 development cases and frozen at git tag `weights-frozen` (commit `d9dca5e`) before the 26 held-out ratings were opened. Every number below can be regenerated:

```bash
fim evaluate --split heldout                        # -> data/results_heldout_{primary,full}.csv
fim stability --split heldout                       # -> data/stability_heldout_primary.csv
python -m tools.analysis.disagreements              # -> data/disagreements_heldout_primary.csv
python -m tools.analysis.sensitivity                # -> data/sensitivity_heldout.csv (tied scores, single cases)
python -m tools.analysis.feedback                   # -> data/feedback_*.csv (checks requested in the proposal feedback)
python -m tools.analysis.weights --llm              # -> data/weights_*.csv (post-hoc weight search)
python -m tools.analysis.llm_combos                 # -> data/llm_combos.csv (our signals + LLM priority + exposure)
python -m tools.analysis.attribution                # -> data/attribution.csv (how much of that comes from CVSS, our signals, the LLM)
python -m tools.analysis.reactions                  # -> data/reactions_*.csv (GitHub reactions; needs a GitHub token)
python -m tools.summaries.build                     # -> data/summaries.json (LLM evidence summaries, checked against their sources)
```

## Summary

1. **Combining the signals did not beat CVSS alone.** On held-out cases, the combined score reached nDCG@10 = 0.747 and CVSS alone 0.785. The difference, −0.03, has a 95% interval of [−0.12, +0.04], so neither is clearly better. Both beat a random ranking (0.678). CVSS has many tied scores; averaged over every order of the ties it scores 0.775, and the conclusion is the same (see Sensitivity).
2. **Package popularity points the wrong way.** Ranking by downloads alone gave 0.614, below random. Removing the reach group raised the combined score to 0.845, the best ranking we measured among the pre-registered ablations. The same pattern appeared on the development cases, so it replicated.
3. **The reviewers rated the bug, and CVSS misses part of it.** Reviewers' Priority followed Exploitability and Exposure more than Impact, and CVSS barely tracks the reviewers' Exposure ratings. The cases we ranked too high all needed a non-default setup or an unusual precondition, which CVSS and our package-level signals cannot see.
4. **The combined score has a popularity bias.** Relative to the reviewers, it ranks cases from smaller projects lower and cases from larger projects higher. This comes from the reach signal; CVSS alone does not show it (see Checks requested in the feedback).

We treat these results as exploratory: 26 held-out cases give intervals of about ±0.1.

## Tuning (development cases, 14)

The candidate settings were fixed in [configs/weight_candidates.yaml](../configs/weight_candidates.yaml) before any ratings existed. `fim tune` scored each on the primary view.

| Setting | nDCG@10 |
| --- | --- |
| **severity-heavy** (severity 3, others 1), chosen | **0.778** |
| severity-reach-heavy | 0.637 |
| project-health-heavy | 0.625 |
| equal-rank | 0.590 |
| no-votes | 0.590 |
| equal-minmax | 0.580 |

Severity-heavy won 98% of 2,000 bootstrap resamples of the development cases, so the choice was not luck. On the same cases, CVSS alone scored 0.915 and the random floor was 0.722. Downloads (Spearman −0.73), earlier advisories (−0.44) and commits (−0.24) were negatively correlated with the reviewers; release age was near zero (+0.04). We kept the pre-registered rule and froze severity-heavy rather than adding new candidates after seeing this, because a new candidate chosen on 14 cases would overfit them.

Effective share of each measure under the frozen weights:

| Measure | Primary view | Full view |
| --- | --- | --- |
| CVSS base score | 50% | 37.5% |
| Downloads (30 days) | 17% | 6% |
| Dependents | — | 6% |
| Commits (90 days) | 8% | 6% |
| Days since release | 8% | 6% |
| OpenSSF Scorecard | — | 12.5% |
| Earlier advisories | 17% | 12.5% |
| Community votes | — | 12.5% |

## Held-out comparison (26 cases)

### Primary view (headline: every signal measured as of disclosure)

| Ranking | nDCG@10 | Combined minus this | 95% interval | P(combined better) |
| --- | --- | --- | --- | --- |
| **Combined** | **0.747** | | | |
| CVSS only | 0.785 | −0.032 | [−0.120, +0.036] | 0.18 |
| Downloads only | 0.614 | +0.153 | [−0.082, +0.403] | 0.88 |
| Without severity | 0.590 | +0.157 | [−0.097, +0.388] | 0.89 |
| Without reach | 0.845 | −0.058 | [−0.144, +0.030] | 0.10 |
| Without maintainer activity | 0.835 | −0.038 | [−0.139, +0.088] | 0.24 |
| Without vulnerability history | 0.715 | +0.019 | [−0.094, +0.120] | 0.70 |
| Random (expected) | 0.678 | | | |

### Full view (adds snapshot dependents, Scorecard and votes; carries hindsight)

| Ranking | nDCG@10 | Combined minus this | 95% interval |
| --- | --- | --- | --- |
| **Combined** | **0.761** | | |
| CVSS only | 0.785 | −0.008 | [−0.084, +0.064] |
| Reach only | 0.617 | +0.164 | [−0.085, +0.412] |
| Votes only | 0.681 | +0.083 | [−0.160, +0.318] |
| Without maintainer activity | 0.856 | −0.058 | [−0.141, +0.028] |
| Without reach | 0.807 | −0.039 | [−0.123, +0.034] |
| Without security practices | 0.759 | +0.022 | [−0.066, +0.112] |
| Without community votes | 0.761 | 0.000 | |

Community votes were not collected for this round, so the votes group is empty: "votes only" is a tie-broken ordering, and removing votes changes nothing. See [REPORT.md, Section 13](REPORT.md#13-deviations-from-the-proposal).

### Per-signal correlation with the reviewers (Spearman, held-out)

| Signal | Development (14) | Held-out (26) |
| --- | --- | --- |
| CVSS base score | +0.67 | +0.22 |
| Downloads (30 days) | −0.73 | −0.36 |
| Earlier advisories | −0.44 | +0.07 |
| Commits (90 days) | −0.24 | −0.05 |
| Days since release | +0.04 | +0.05 |

Overall rank correlation with the reviewers on held-out cases: combined score +0.14, CVSS alone +0.22.

### Metrics that turned out uninformative

- **High-priority cases in the top 10.** Only 2 of the 26 held-out cases averaged Priority 4 or more, so every ranking scored 1. The reviewers used the top of the scale rarely (Priority averages per case: six at 2.0, three at 2.5, ten at 3.0, five at 3.5, one at 4.5, one at 5.0).

## Reviewer agreement

| | Development | Held-out |
| --- | --- | --- |
| Quadratic weighted kappa on Priority | 0.79 | 0.73 |
| Cases with a Priority gap of 2 or more | 0 | 0 |
| Mean confidence (1–3), R1 / R2 | | 2.77 / 2.31 |

Agreement is substantial.

## Sensitivity: tied scores and single cases

Reproduce with `python -m tools.analysis.sensitivity` (writes `data/sensitivity_heldout.csv`). The headline numbers above stay as pre-registered; this section qualifies them.

**Tied scores.** The pre-registered nDCG@10 breaks equal scores by case ID. CVSS gives the same score to many cases (16 of the 26 held-out cases share a score with another case, five of them at 9.8), so its result partly depends on how the cases happen to be numbered. Averaging exactly over every order of the tied cases (`fim.evaluate.ndcg_ties`):

| Ranking | Ties by case ID (pre-registered) | Ties averaged | Minus CVSS, ties averaged [95% CI] |
| --- | --- | --- | --- |
| CVSS alone, held-out | 0.785 | 0.775 | |
| Combined (frozen), held-out | 0.747 | 0.747 | −0.03 [−0.09, +0.06] |
| CVSS alone, all 40 | 0.813 | 0.757 | |

The held-out conclusion does not change. On all 40 cases the case-ID order flattered CVSS by 0.06, which mattered for the exploratory comparisons below; those now use the tie-averaged metric throughout.

**Single cases.** Only 2 held-out cases were rated 4 or higher, C029 nvflare (5.0) and C018 authlib (4.5), and nDCG@10 mostly rewards placing them. CVSS ranks C029 2nd but C018 16th. We removed each held-out case in turn, re-ranked the other 25 and recomputed each ranking's difference from CVSS (ties averaged):

| Ranking | Minus CVSS, all 26 | Range over the 26 drop-one runs | Drop-one runs that flip the sign |
| --- | --- | --- | --- |
| Combined (frozen) | −0.03 | −0.06 to +0.04 | 1 |
| Reach only | −0.16 | −0.25 to −0.05 | 0 |
| Without reach | +0.07 | +0.02 to +0.08 | 0 |
| Without maintainer activity | +0.06 | −0.02 to +0.07 | 3 |
| LLM alone, gpt-oss-120b high (exploratory) | +0.13 | +0.09 to +0.18 | 0 |
| CVSS + LLM exposure, gpt-oss-120b high (exploratory) | +0.08 | +0.07 to +0.11 | 0 |
| Our signals + LLM exposure, gpt-oss-120b high (exploratory) | +0.11 | +0.07 to +0.19 | 0 |
| LLM alone, Claude (exploratory) | +0.18 | +0.13 to +0.22 | 0 |
| CVSS + LLM exposure, Claude (exploratory) | +0.10 | +0.08 to +0.14 | 0 |
| Our signals + LLM exposure, Claude (exploratory) | +0.11 | +0.08 to +0.14 | 0 |

Removing one case moves the absolute nDCG values by up to about 0.06, but no single case decides the direction of the main comparisons: the combined score stays level with CVSS, and the LLM rankings of both models stay ahead in every run. The LLM rankings are exploratory (see below); Claude and gpt-oss at high effort both said they recognized C029 and C018 (at medium effort, gpt-oss recognized only C018).

## Stability (primary view, held-out)

Each group weight was multiplied by a random factor in [0.75, 1.25], 1,000 times.

- 8 of the top 10 cases stay in the top 10 in nearly every run.
- 2 cases are unstable (in the top 10 in 20–80% of runs): C024 sentry-sdk and C036 pillow.
- Mean rank spread: 2.8 places.

The ranking is fairly robust to the exact weights; the weak results come from what the signals measure, not from fine-tuning.

## Disagreement analysis

Rank gap = our rank − the reviewers' rank (1 = most urgent). Full table: `data/disagreements_heldout_primary.csv`.

### We ranked these too high

| Case | Package | Ours | Reviewers | CVSS | Why the reviewers rated it lower (their notes) |
| --- | --- | --- | --- | --- | --- |
| C038 | luigi | 8 | 23.5 | 8.8 | CSRF that leaks only task metadata, from a scheduler that is usually internal |
| C040 | poetry | 4 | 19 | 9.8 | Code execution, but Windows-only and needs a planted file in the project directory |
| C036 | pillow | 10 | 23.5 | 7.5 | ReDoS that needs attacker-controlled color strings, which few apps accept |
| C024 | sentry-sdk | 10 | 23.5 | 7.6 | Needs a non-default combination of settings, and leaks only to people with Sentry access |

### We ranked these too low

| Case | Package | Ours | Reviewers | CVSS | Why the reviewers rated it higher (their notes) |
| --- | --- | --- | --- | --- | --- |
| C020 | dbt-core | 24 | 5 | 3.2 | Access tokens written into a lock file that teams commit: a real secret leak that also forces token rotation |
| C018 | authlib | 16 | 2 | 7.4 | JWT algorithm confusion lets anyone with the public key forge tokens under default usage |
| C031 | ceilometer | 26 | 12.5 | 4.0 | Service credentials written to logs at default verbosity |
| C032 | ironic | 25 | 12.5 | 5.3 | Missing checksum checks let a tampered image reach bare-metal nodes |

### What the gaps have in common

- **Preconditions and defaults.** The over-ranked cases scored high on CVSS, which rates the worst case, but each needed a non-default setup, a platform or an unusual input. Across the five cases with the largest gap in each direction (rank gap of 10 or more), mean reviewer Exposure was 3.0 for the over-ranked cases and 3.8 for the under-ranked ones. CVSS correlates with the reviewers' Exposure ratings at only +0.06 (R1) and +0.23 (R2).
- **Secret leaks and authentication flaws.** Three of the four under-ranked cases leak credentials or forge identity. CVSS scored them moderately (3.2–7.4), but reviewers saw a high practical cost: rotating tokens, cleaning logs, trusting forged logins.
- **Popularity is not urgency for the maintainer.** The rubric asks how urgent the fix is for a team that already depends on the package, so how many other people use it is irrelevant to the answer. Popular packages such as pillow and sentry-sdk got a boost from downloads; small infrastructure projects such as ceilometer and ironic were pushed down by low downloads and activity.
- **What drives the reviewers' Priority.** Spearman correlation of Priority with each supporting rating: Exploitability +0.49 (both reviewers), Exposure +0.42 / +0.55, Impact +0.31 / +0.41.

## Checks requested in the proposal feedback

Classmate reviewers asked for a worked example, a case with missing data, a test of the maintainer-activity weight and a check for bias against small projects. Reproduce with `python -m tools.analysis.feedback`. All four use the frozen pipeline and the primary view; checks 2 to 4 are post-hoc and change nothing in the headline.

### 1. Worked example: how one case gets its score

C018 authlib, held-out: JWT algorithm confusion that lets anyone with the public key forge tokens. Each measure is ranked among the 26 held-out cases (ties share the average rank) and rescaled to 0–1, with 1 the most urgent end. The frozen group weights are severity 3, reach 1, maintainer activity 1 (split equally between its two measures) and vulnerability history 1. Security practices and votes have no measure in the primary view and drop out, so the weights sum to 6 and are divided by 6.

| Measure | Raw value | Rank among 26 (1 = most urgent) | Rescaled 0–1 | Weight | Contribution |
| --- | --- | --- | --- | --- | --- |
| CVSS base score | 7.4 | 16 | 0.40 | 3/6 = 0.500 | 0.200 |
| Downloads, 30 days before disclosure | 10.4 M | 6 | 0.80 | 1/6 = 0.167 | 0.133 |
| Commits, 90 days before (fewer = more urgent) | 26 | 5 | 0.84 | 0.5/6 = 0.083 | 0.070 |
| Days since last release | 5 | 11 | 0.56 | 0.5/6 = 0.083 | 0.047 |
| Earlier advisories | 0 | 15 | 0.22 | 1/6 = 0.167 | 0.037 |
| **Score** | | | | | **0.487** |

The score of 0.487 puts C018 16th of 26; the top case, C016, scores 0.747. CVSS alone also puts it 16th. The reviewers put it 2nd (relevance 4.5) because the flaw works under default usage, which none of the five measures captures. This one case accounts for much of the gap between every structured ranking and the reviewers (see Sensitivity).

### 2. Missing data: an uncertain recommendation

None of the 40 study cases has a missing value in the primary view, so this example comes from the demo. GHSA-248v-346w-9cwc (certifi, removal of the GLOBALTRUST root certificate) has no CVSS score. Its severity weight (0.5 of 1) is shared among the available measures in proportion to their weights: downloads and earlier advisories 0.333 each, commits and release age 0.167 each.

| Assumption about the missing CVSS | Score | Position among the 40 study cases |
| --- | --- | --- |
| Weight redistributed (what the score does) | 0.80 | #1 |
| CVSS at the least urgent end | 0.40 | #29 |
| CVSS at the most urgent end | 0.90 | #1 |

The redistributed score ranks a certificate-store update first, mostly because certifi is downloaded more than any study package; if its severity were known, it could sit anywhere from #1 to #29. Redistribution is a reasonable default, but with one heavy measure missing the position says little. The demo now shows this range ("could be #1–#29") whenever a measure is missing. With Claude's exposure rating added, the range narrows to #1–#15.

### 3. Maintainer-activity weight: is "less active = more urgent" supported?

The proposal assumed lower activity raises priority, after Zimmermann et al. Reviewer 3 questioned it. We varied only the maintainer-activity weight (frozen value 1) and also tried the opposite direction (more activity = more urgent). nDCG@10 averages over tie orders.

| Weight | 0 | 0.25 | 0.5 | 1 (frozen) | 1.5 | 2 | 3 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Development, less activity = more urgent | 0.781 | 0.780 | 0.780 | 0.778 | 0.774 | 0.744 | 0.740 |
| Development, more activity = more urgent | 0.781 | 0.770 | 0.770 | 0.776 | 0.778 | 0.855 | 0.856 |
| Held-out, less activity = more urgent | **0.835** | 0.810 | 0.758 | 0.747 | 0.739 | 0.724 | 0.737 |
| Held-out, more activity = more urgent | **0.835** | 0.831 | 0.777 | 0.705 | 0.691 | 0.689 | 0.692 |

On held-out cases the score is best with no maintainer-activity weight at all, in either direction. Development cases mildly favour the opposite direction at high weights, and held-out cases contradict that. The single measures agree: Spearman with Priority (oriented as frozen) is −0.24 and −0.05 for commits, and +0.04 and +0.05 for release age, on development and held-out cases. The data do not support "less active = more urgent". This is not evidence against Zimmermann et al.: they studied how long unmaintained packages stay exposed across the ecosystem, while our reviewers judged how urgent one bug is for a team that uses the package.

### 4. Project size: does the score push small projects down?

We split all 40 cases at the median downloads (188,570 per month) and measured each case's signed gap: our position minus the reviewers' position, as a share of its split's list. A positive gap means the case was ranked less urgent than the reviewers ranked it.

| Ranking | Smaller half (20) | Larger half (20) | Difference [95% CI] |
| --- | --- | --- | --- |
| Combined (frozen) | +0.09 | −0.09 | +0.19 [−0.04, +0.41] |
| CVSS alone | +0.02 | −0.02 | +0.03 [−0.17, +0.24] |
| Without reach | +0.03 | −0.03 | +0.07 [−0.16, +0.28] |

The combined score ranks smaller projects about a fifth of the list lower than larger ones, relative to the reviewers, who in fact rated the smaller half slightly more urgent (mean Priority 3.23 vs 2.65). Removing reach shrinks the gap to about a third of its size. The interval includes zero at 40 cases, but the direction matches the disagreement analysis (ceilometer and ironic pushed down) and the concern the reviewers raised in the proposal feedback.

## Interpretation

Our score answers "which vulnerabilities affect the most people, in the healthiest-looking projects?" The reviewers answered "how urgent is this bug for a project that uses the package?" On that second question, severity carries most of the signal, and package-level reach and health signals do not help: reach actively hurts. The combined score did not beat CVSS, and CVSS itself is a weak predictor because it does not encode whether the vulnerable path is on by default.

This is a null result for the headline hypothesis, reported as planned in the [proposal](PROPOSAL.md). It points to two concrete improvements:

1. **Measure the bug, not only the package.** A signal for "vulnerable path is on by default" or "needs a non-default configuration" (from the advisory text, or the CVSS attack-complexity and privileges fields) targets exactly the cases we got wrong.
2. **Ask a population question to test reach fairly.** A second rubric question, such as "how urgent is this for the Python ecosystem as a whole?", would let reach be evaluated on what it measures.

## Exploratory: could different weights beat CVSS? (post-hoc)

Reproduce with `python -m tools.analysis.weights --llm` (writes `data/weights_search.csv`, `data/weights_search_llm.csv` and `data/weights_summary.csv`; about a minute, no API calls). The frozen weights and the headline result are unchanged.

We gave each of the five primary measures a weight of 0, ½, 1, 2 or 3, which makes 2,851 distinct weightings once proportional duplicates are removed. Each was scored with the frozen pipeline's normalization and missing-data rule, with ties averaged. We report the outcome three ways, because choosing among 2,851 weightings on 26 cases will find a winner by chance:

| Estimate | Weights | Held-out nDCG@10 | Minus CVSS |
| --- | --- | --- | --- |
| CVSS alone | cvss | 0.775 | |
| Frozen | cvss 3, downloads 1, commits ½, days ½, prior 1 | 0.747 | −0.03 |
| **1. Tuned on the 14 dev cases**, scored once on held-out | cvss 3, commits 1 | **0.744** | **−0.03** [−0.07, +0.06] |
| **2. Nested**: tuned on one project-disjoint half of all 40, scored on the other (500 splits) | varies | | **−0.07** [−0.33, +0.04], better in 18% |
| 3. Tuned on held-out (a ceiling, overfit by construction) | cvss 3, days 2, prior 3 | 0.883 | +0.11 |

- **Tuning properly does not help.** The weighting chosen on dev, a finer version of what `fim tune` did, scores the same as the frozen one on held-out. The nested estimate is below zero: on unseen cases, weights tuned on the rest do worse than CVSS alone in 82% of splits. Tuning on 14 to 20 cases fits noise.
- **The 0.883 is not a result.** Only 9% of all weightings beat CVSS on held-out, and the best of them puts heavy weight on earlier advisories and days since release. Both of those correlated negatively with the reviewers on the dev cases, so this weighting could not have been chosen in advance.
- **Adding an LLM's exposure rating as a sixth measure** (weights 0–3, 3,969 weightings). With gpt-oss-120b at high effort: tuned on dev, 0.830 on held-out (+0.06 [+0.01, +0.13]); nested −0.01 [−0.21, +0.10], better in 50%. With Claude: tuned on dev, 0.781 (+0.01 [−0.05, +0.13]); nested +0.03 [−0.16, +0.14], better in 71%. Tuning usually picks CVSS plus LLM exposure and drops the project signals, and does worse than the fixed rankings in the LLM section below (0.857 and 0.876 for CVSS + LLM exposure), so the extra freedom adds noise, not signal.

The answer to "can re-weighting our signals beat CVSS?" is no, not in a way that would hold on new cases. What helps is a new kind of input (the bug's exposure, read from the advisory), not a different mix of the package-level signals.

## Exploratory: a bug-level "version 2" (post-hoc)

**These variants were designed after the held-out results and the disagreement analysis were seen, so none of this can show that a new score beats CVSS.** That needs new cases rated under a new freeze. The frozen pipeline was not changed. Reproduce with `python -m tools.analysis.v2` (outputs `data/v2_features.csv` and `data/v2_results.csv`).

**New measures**, each aimed at a gap the disagreement analysis found:

| Measure | What it is | Coverage |
| --- | --- | --- |
| Exploitability | CVSS exploitability sub-score from the advisory's vector: attack vector, complexity, privileges, user interaction | 40/40 |
| EPSS | FIRST's modelled probability of exploitation, first score within 30 days of disclosure (a small, recorded look-ahead) | 33/40 (none before April 2021) |
| CWE class | Consequence tier of the advisory's CWEs: 4 code execution or injection, 3 authentication, crypto, integrity or secrets, 2 web-client attacks and information disclosure, 1 denial of service. Fixed from the CWE definitions in [tools/analysis/v2.py](../tools/analysis/v2.py) | 40/40 |

**Variants** (all fixed before any was scored; equal weights unless noted):

- **A:** the frozen score without reach
- **B:** CVSS + exploitability
- **C:** B + EPSS
- **D:** B + CWE class
- **E:** all four bug-level measures
- **F:** E plus a light project-health term

### Results

All values average over the order of tied scores (see Sensitivity). A first version of this table broke ties by case ID, which flattered CVSS on all 40 cases (0.813 instead of 0.757); `data/v2_results.csv` keeps both columns.

| Ranking | nDCG@10, all 40 | minus CVSS [95% interval] | nDCG@10, held-out 26 | minus CVSS [95% interval] |
| --- | --- | --- | --- | --- |
| Frozen score (v1) | 0.697 | −0.06 [−0.20, +0.03] | 0.747 | −0.03 [−0.09, +0.06] |
| **CVSS only** | **0.757** | | **0.775** | |
| A: v1 without reach | 0.752 | −0.01 [−0.06, +0.08] | 0.845 | +0.07 [−0.03, +0.11] |
| B: CVSS + exploitability | 0.763 | +0.01 [−0.04, +0.07] | 0.770 | −0.01 [−0.06, +0.07] |
| C: B + EPSS | 0.817 | +0.06 [−0.04, +0.14] | 0.819 | +0.04 [−0.07, +0.11] |
| D: B + CWE class | 0.791 | +0.03 [−0.03, +0.08] | 0.784 | +0.01 [−0.04, +0.08] |
| E: all bug-level | 0.827 | +0.07 [−0.03, +0.12] | 0.836 | +0.06 [−0.06, +0.12] |
| F: E + project health | 0.817 | +0.06 [−0.04, +0.12] | 0.835 | +0.06 [−0.07, +0.12] |
| Random (expected) | 0.599 | | 0.678 | |

"Minus CVSS" is the observed difference; the interval comes from a paired bootstrap. (An earlier version reported the bootstrap mean, which differs from the observed difference by up to 0.03 and in one row had the opposite sign.)

**Honest estimate (nested selection).** Over 1,000 random project-disjoint half splits of all 40 cases, we picked the best of A–F on one half and compared it with CVSS on the other half. The chosen variant scored **+0.01 [−0.08, +0.09]** relative to CVSS and beat it in 61% of splits. E was picked most often, in 42% of splits. (With ties broken by case ID, the first version reported −0.02 [−0.11, +0.06] and 31%.)

### What it shows

1. **Removing reach repairs most of the damage.** Every bug-level variant matches or slightly beats CVSS (differences of −0.01 to +0.07 on either case set, all intervals including zero), while the frozen score trails it. Our signals didn't fail because they were weighted badly; downloads point away from what the reviewers judged.
2. **The new measures capture what they were meant to, but not what drove Priority.** The CVSS exploitability sub-score tracks the reviewers' Exploitability ratings (Spearman +0.51), and CWE class tracks their Impact ratings (+0.56). Neither beats CVSS as a ranking, and EPSS is unrelated to the reviewers' Exploitability (+0.05).
3. **The gap is exposure.** The cases we got most wrong turned on whether the vulnerable path is on by default. No public structured signal records that; it lives in the advisory text.
4. **Bottom line:** with public, structured signals and 40 cases, we found no score that reliably beats CVSS for urgency as maintainers judge it. The nested estimate is centred near zero. A fair test of a version 2 needs fresh cases, and probably an exposure signal read from the advisory text.

## Exploratory: an LLM reading the advisory (post-hoc)

**Status: exploratory.** We designed this after the held-out results pointed to exposure as the missing signal. It does not change the frozen result above. Reproduce with `python -m tools.analysis.llm --effort high --runs 5` (gpt-oss-120b on Groq, needs `GROQ_API_KEY`), `--effort medium --runs 3` for the first open-weight run, and `--model claude-opus-5-5` for the closed comparison (needs `ANTHROPIC_API_KEY`). Responses are cached under `data/raw/llm/`.

**Setup.**
- **Input:** each case's blinded card from the reviewer packet. It has no IDs, no CVSS score and no severity statements.
- **Rubric:** the same questions the reviewers answered (Priority, Impact, Exploitability, Exposure, Confidence). The model also reports whether it recognized the vulnerability.
- **Rankings,** fixed in code before the first call: the LLM's Priority alone; CVSS + the LLM's Exposure (equal weights); our signals + the LLM's Exposure (frozen weights, Exposure at 3, the weight of severity). The combined rankings add only Exposure, so severity is not counted twice.
- **Models.** The open-weight **gpt-oss-120b** (OpenAI; anyone can download the weights), hosted on Groq at temperature 0: first at medium reasoning effort with three runs per case (157k input and 82k output tokens), then, as a follow-up fixed before it was run, at high effort with five runs (260k and 294k). **Claude Opus 5.5**, a closed model, three runs per case (239k and 19k), as a comparison. Claude was in fact run first; we lead with the open-weight model because anyone can reproduce it. All three use the same cards, rubric, schema and rankings.

nDCG@10 with ties averaged; the LLM's 1–5 ratings tie often, and so does CVSS. Minus CVSS is the observed difference with a paired-bootstrap 95% interval.

**Held-out 26 cases:**

| Ranking | gpt-oss-120b, high effort, 5 runs | gpt-oss-120b, medium effort, 3 runs | Claude Opus 5.5 (closed) |
| --- | --- | --- | --- |
| CVSS alone | 0.775 | 0.775 | 0.775 |
| **LLM alone** (its Priority) | **0.907**, +0.13 [+0.01, +0.25] | 0.879, +0.10 [−0.03, +0.26] | **0.956**, +0.18 [+0.04, +0.32] |
| CVSS + LLM exposure | 0.857, +0.08 [+0.02, +0.18] | 0.799, +0.02 [−0.05, +0.12] | 0.876, +0.10 [+0.002, +0.17] |
| Our signals + LLM exposure | 0.890, +0.11 [+0.003, +0.23] | 0.760, −0.02 [−0.11, +0.11] | 0.883, +0.11 [+0.01, +0.20] |
| Frozen score (v1) | 0.747, −0.03 [−0.09, +0.06] | 0.747 | 0.747 |
| Random (expected) | 0.678 | 0.678 | 0.678 |

**All 40 cases:**

| Ranking | gpt-oss-120b, high | gpt-oss-120b, medium | Claude Opus 5.5 |
| --- | --- | --- | --- |
| CVSS alone | 0.757 | 0.757 | 0.757 |
| LLM alone | 0.847, +0.09 [−0.01, +0.23] | 0.854, +0.10 [−0.05, +0.25] | 0.930, +0.17 [+0.06, +0.29] |
| CVSS + LLM exposure | 0.780, +0.02 [−0.13, +0.17] | 0.747, −0.01 [−0.18, +0.15] | 0.872, +0.12 [+0.02, +0.20] |
| Our signals + LLM exposure | 0.753, −0.00 [−0.16, +0.18] | 0.693, −0.06 [−0.24, +0.10] | 0.853, +0.10 [−0.06, +0.18] |
| Frozen score (v1) | 0.698, −0.06 [−0.20, +0.03] | 0.698 | 0.698 |

A first version of these tables broke ties by case ID (Claude's LLM alone 0.970, CVSS 0.785 on held-out cases); the `data/llm_results*.csv` files keep both columns. Removing one held-out case at a time, every LLM ranking of gpt-oss at high effort and of Claude stays ahead of CVSS in all 26 runs (see Sensitivity).

**How the models rate.**

| | gpt-oss-120b, high | gpt-oss-120b, medium | Claude Opus 5.5 |
| --- | --- | --- | --- |
| Priority kappa with R1 / R2, held-out (R1 vs R2: 0.73) | 0.19 / 0.20 | 0.30 / 0.24 | 0.81 / 0.83 |
| Mean Priority (reviewers: 2.94) | 4.00 | 3.88 | 2.86 |
| Mean absolute difference from the reviewers' Priority | 1.07 | 0.99 | 0.34 |
| Spearman with the reviewers' Impact / Exploitability / Exposure | +0.84 / +0.70 / +0.60 | +0.87 / +0.63 / +0.64 | +0.89 / +0.87 / +0.82 |
| Exposure: Spearman with Priority, held-out (CVSS: +0.22) | +0.54 | +0.25 | +0.48 |
| Same Priority in every run | 60% of cases (5 runs) | 52% (3 runs) | 90% (3 runs) |
| Said it recognized the vulnerability | 26 of 40 | 15 of 40 | 27 of 40 |

gpt-oss and Claude agree only moderately with each other (Priority kappa 0.20–0.21; Spearman +0.54–0.55 for Priority and +0.57–0.68 for Exposure). gpt-oss rates about one point more urgent than the reviewers and rarely uses the low end, which is why its kappa is low while its ranking is good: the rankings use only the order of its ratings.

**Hindsight check.** Spearman with the reviewers' Priority over the whole list, split by what each model said it recognized:

| | gpt-oss-120b, high | gpt-oss-120b, medium | Claude Opus 5.5 |
| --- | --- | --- | --- |
| Recognized: LLM / CVSS | 26 cases: +0.63 / +0.35 | 15 cases: +0.67 / +0.11 | 27 cases: +0.76 / +0.47 |
| Not recognized: LLM / CVSS | 14 cases: +0.50 / +0.45 | 25 cases: +0.56 / +0.50 | 13 cases: +0.64 / +0.12 |

Claude said it recognized both held-out cases that carry most of nDCG@10 (C029 and C018, see Sensitivity); in one test response it named the CVE. gpt-oss at high effort also said it recognized both. At medium effort it rated C029 5.0 without claiming to recognize it.

### What it shows

1. **An LLM reading the advisory ranks ahead of CVSS on held-out cases, with the open-weight model as well as the closed one.** gpt-oss-120b at high effort is ahead by +0.13 [+0.01, +0.25] and Claude by +0.18 [+0.04, +0.32]; neither depends on a single case. At medium effort gpt-oss shows the same direction only as a trend.
2. **Adding the LLM's exposure rating helps on held-out cases** (gpt-oss at high effort +0.08 and +0.11, Claude +0.10 and +0.11). On all 40 cases, the gain holds for Claude and disappears for gpt-oss, so for the open-weight model this rests on the held-out cases.
3. **The rubric is learnable from the text.** Claude rates like a third reviewer; gpt-oss orders the cases well but is not calibrated like one. Either way, what CVSS misses is written in the advisory.
4. **Caveats:**
   - The models may remember some cases. For gpt-oss at high effort the edge over CVSS on the cases it did not recognize is small (+0.50 against +0.45), so memory may explain part of its result. Claude keeps its edge on the cases it did not recognize, but that rests on 13 cases and the model's own report.
   - "LLM alone" answers the same Priority question that defines relevance, so it is closer to a third reviewer than to a signal tested on equal terms with CVSS.
   - The same people who saw the results designed this test, and the high-effort setting was added after the medium-effort result was seen (though fixed before it was run).
   - A confirmatory test needs fresh cases disclosed after the models' training data.
5. **Reproducibility.** The open-weight result can be rerun by anyone with the weights or a hosted copy, which answers part of the transparency concern in REPORT.md, Section 5. Hosted inference is still not bit-for-bit deterministic, even at temperature 0.

### Follow-up runs, fixed before any was run

On November 27, before running any of them, we fixed three follow-up runs and committed to reporting all of them (REPORT.md, Section 10): gpt-oss-120b at high reasoning effort with five runs per case (reported above), and two larger open-weight models, DeepSeek-V4-Pro and GLM-5.3, at medium effort with three runs. **DeepSeek-V4-Pro and GLM-5.3 have not been run yet:** they need OpenRouter credit. They will be reported here with the same tables when they are.

### The full method: our signals + LLM priority + LLM exposure (post-hoc)

Reproduce with `python -m tools.analysis.llm_combos` (writes `data/llm_combos.csv`; no API calls). This adds both LLM ratings to the frozen score. Nothing is tuned: each LLM measure gets the weight CVSS already has (3), the rule the pre-registered "ours + exposure" ranking used. Half and double that weight are shown as a check. All inputs are rank-normalized, so a model's calibration does not matter, only its order.

Held-out 26, nDCG@10, minus CVSS alone (0.775) [95% CI]:

| Ranking | gpt-oss-120b, high | gpt-oss-120b, medium | Claude Opus 5.5 |
| --- | --- | --- | --- |
| LLM priority alone | 0.907, +0.13 [+0.01, +0.25] | 0.879, +0.10 [−0.03, +0.26] | 0.956, +0.18 [+0.04, +0.32] |
| Ours + exposure (pre-registered) | 0.890, +0.11 [+0.003, +0.23] | 0.760, −0.02 [−0.11, +0.11] | 0.883, +0.11 [+0.01, +0.20] |
| **Ours + priority + exposure** | **0.932, +0.16 [+0.03, +0.24]** | **0.863, +0.09 [−0.04, +0.20]** | **0.950, +0.17 [+0.06, +0.27]** |
| same, LLM weights halved / doubled | 0.932 / 0.934 | 0.896 / 0.898 | 0.941 / 0.955 |
| CVSS + priority + exposure | 0.933, +0.16 [+0.04, +0.23] | 0.883, +0.11 [−0.02, +0.20] | 0.942, +0.17 [+0.05, +0.26] |

On all 40 cases the full method scores 0.816 with gpt-oss at high effort (+0.06 [−0.09, +0.20]), 0.818 at medium effort (+0.06 [−0.13, +0.20]) and 0.944 with Claude (+0.19 [+0.07, +0.28]).

- **Adding the LLM's priority is what helps.** The full method is no better than the LLM's priority alone, so our package-level signals add nothing on top; they are carried along.
- **With the open-weight model, the full method is clearly ahead on held-out cases at high effort (+0.16) but not on all 40 cases.** With Claude it is ahead on both.
- The LLM's priority answers the same question that defines relevance, so these rankings are partly the third-reviewer setup described above, not a fair test of signals.

**Where the full method's gain comes from.** Reproduce with `python -m tools.analysis.attribution` (writes `data/attribution.csv`). We split the full method into three parts (CVSS; our package signals: downloads, commits, release age, earlier advisories; and the LLM's Priority and Exposure) and computed each part's exact Shapley value: its average gain in nDCG@10 when added, over every order in which the three parts could be added, starting from a random order. The weights stay as above. The three shares add up to the full method's gain over random.

| Share of the gain over random, held-out 26 | gpt-oss-120b, high (0.677 → 0.932) | gpt-oss-120b, medium (0.677 → 0.863) | Claude Opus 5.5 (0.677 → 0.950) |
| --- | --- | --- | --- |
| CVSS | 25% [−42%, 50%] | 33% | 27% [−23%, 50%] |
| Our package signals | −13% [−48%, +20%] | −19% | −14% [−37%, +14%] |
| LLM ratings | 88% [65%, 147%] | 86% | 87% [68%, 133%] |

On all 40 cases: CVSS 43%, package signals −36%, LLM 93% with gpt-oss at high effort; CVSS 57%, package signals −33%, LLM 76% at medium effort; CVSS 35%, package signals −18%, LLM 83% with Claude. Brackets are 95% bootstrap intervals over cases. For gpt-oss at medium effort they are too wide to be useful (the gain itself is small in many resamples), so only the point values are shown.

The LLM ratings carry most of the gain with every model and setting, CVSS adds a smaller part, and our package signals subtract from it. In weight, our frozen score is half of the full method (CVSS a quarter, package signals a quarter); in effect, its package-level half makes the ranking slightly worse.

## LLM evidence summaries (the proposal's extension)

The proposal planned an optional layer in which "an open-weight model summarizes each item's evidence, and we check each summary against its sources." Reproduce with `python -m tools.summaries.build` (writes `data/summaries.json`; `fim feed` shows each summary under its case). The summaries explain the ranking and never change it; nothing in the evaluation reads them.

- **Model:** gpt-oss-120b on Groq, medium reasoning effort, temperature 0.
- **Input per case:** the advisory as the reviewers saw it, our five primary signal values with each value's position among the 40 cases, and the case's rank.
- **Output:** a 2–4 sentence summary for a maintainer (88 words on average) and a list of every factual claim it makes, each citing a verbatim quote from the advisory or one of the signal values.
- **The check is code, not another model.** Each quote must appear in the advisory (case, whitespace and Markdown ignored), each cited signal value must match the data, and every number in the summary must appear in the evidence.

| | Result |
| --- | --- |
| Summaries written | 32 of 40 (the other 8 hit Groq's daily token cap and are retried on the next run) |
| Claims checked | 287, about 9 per summary |
| Claims supported | 285 (99.3%): 95 of 97 advisory quotes, all 190 signal values |
| Numbers in a summary that are not in the evidence | none |
| Summaries fully verified | 30 of 32 |

Both failures are quotes that do not appear word for word in the advisory: one (C021) runs on with words the advisory does not contain, and one (C030) alters the example payload the advisory gives. A first version of the checker also rejected 15 correct signal claims, because a copied label such as "Downloads (30 days before disclosure)" or the note "(1 = most urgent)" put numbers into the claim that are not the measure's value; the checker now ignores the label, and the figures above use the corrected check. The cached answers were re-checked, not regenerated.

## Exploratory: GitHub reactions as a stand-in for community votes (post-hoc)

Community votes were not collected (REPORT.md, Section 13). As a public stand-in, `python -m tools.analysis.reactions` (needs a GitHub token; writes `data/reactions_features.csv` and `data/reactions_results.csv`) counts activity on each bug's fix discussion:

- **Threads:** every GitHub issue or pull request the advisory links, plus the pull requests GitHub associates with each linked fix commit.
- **Measures:** net thumbs (up minus down), reactions of any kind, and comments.
- **Window:** activity up to 30 days after disclosure, the same look-ahead as EPSS.

We fixed these definitions before looking at any result.

**There is almost nothing to measure.** 26 of the 40 cases have a linked thread. Only **4** received any reaction within 30 days, and still only 4 counting every reaction to date (at most 6 on one case). Security fixes are usually reviewed privately and merged quietly, so their public threads get little attention. Comments are more common (19 cases, median 2.5 among cases with a thread).

| Ranking | nDCG@10, all 40 | nDCG@10, held-out 26 | Held-out minus CVSS [95% CI] |
| --- | --- | --- | --- |
| CVSS alone | 0.757 | 0.775 | |
| Net reactions alone | 0.622 | 0.719 | −0.06 [−0.20, +0.08] |
| Comments alone | 0.685 | 0.785 | +0.01 [−0.16, +0.20] |
| CVSS + net reactions | 0.733 | 0.784 | +0.01 [−0.04, +0.07] |
| Frozen score + net reactions (weight 1) | 0.643 | 0.759 | −0.02 [−0.09, +0.06] |

Over the cases with a thread, net reactions are unrelated to Priority (Spearman +0.03); comments are weakly related (+0.25). None of these is usable in place of community votes. Votes would have to be collected from people shown the cases, as planned.

## Limitations

- **Sample size:** 26 held-out cases; intervals of about ±0.1 on nDCG@10.
- **Compressed ratings:** only 2 held-out cases rated 4 or more, which also made the high-priority metric uninformative and gives those two cases most of the weight in nDCG@10 (see Sensitivity).
- **Tied scores:** the pre-registered metric breaks ties by case ID; the tie-averaged values are reported alongside.
- **Advisory text is today's version:** reviewers saw the current OSV text, with scores and IDs removed. 39 of the 40 advisories were last edited more than 30 days after disclosure (median 863 days), so the text may include details that were not known at disclosure.
- **Snapshot signals:** dependents and Scorecard are current values, not as of disclosure (full view only).
- **No community votes** were collected; GitHub reactions on the fix discussions are too sparse to stand in for them (4 of 40 cases have any).
- **Sample bias:** cases were drawn only from repositories with Scorecard data, which leans toward larger projects.
- **Python only:** results may not generalize to other ecosystems.
- **LLM results are post-hoc,** may be inflated by the model remembering the vulnerabilities, and depend on the model and its settings: the gain is clear for Claude Opus 5.5 on both case sets; for gpt-oss-120b it is a trend at medium effort and clear on held-out cases (but not on all 40) at high effort.
