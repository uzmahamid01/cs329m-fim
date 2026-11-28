# From Identification to Mitigation: Combining Public Signals to Prioritize Security Issues in Python Packages

Adam Royal Johnson, Christina Farhat, Uzma Hamid · CS 329M, Stanford · December 2026

## Abstract

Automated tools, now including AI systems, report vulnerabilities in open-source code faster than volunteer maintainers can fix them, so someone has to decide what to fix first. We built a transparent score that ranks vulnerabilities in PyPI packages by combining public signals: the CVSS severity score, downloads, maintainer activity and earlier advisories, each measured as of the day the vulnerability was disclosed. We tested it against blind ratings from two outside reviewers on 40 historical cases from 33 projects: 14 cases to choose the weights and 26 held out, split by project. The weights were frozen in git before the held-out ratings were opened.

The combined score did not beat CVSS alone. Its nDCG@10 was 0.747, against 0.785 for CVSS; the difference is −0.03 with a 95% interval of [−0.12, +0.04]. Downloads pointed the wrong way: removing them raised the score to 0.845. A grid search over 2,851 weightings found nothing that would hold on new cases. The reviewers' disagreements with every structured ranking traced to one property that no structured signal records: whether the vulnerable code path is active in a default setup. In post-hoc experiments, an LLM reading the same blinded advisory text ranked the held-out cases closer to the reviewers than CVSS did: 0.907 with the open-weight gpt-oss-120b at high reasoning effort and 0.956 with the closed Claude Opus 5.5, with the LLM carrying nearly 90% of the improvement. For the open-weight model the gain did not hold across all 40 cases, and both models may remember some of these public cases. We report the main result as a null result and the LLM result as a lead that needs fresh cases to confirm.

## 1. Introduction

Finding a vulnerability is no longer the hard part. By May 2026 Anthropic's Claude Mythos Preview had flagged 23,019 candidate vulnerabilities across more than 1,000 open-source projects [1], and maintainers had already complained about being flooded with automated reports [2, 3]. What limits the step from identification to mitigation is human time: someone has to read each report, judge how urgent it is and schedule a fix.

The usual shortcut is to sort by CVSS, the 0–10 severity score attached to most advisories [9]. CVSS describes the bug in isolation and assumes the worst case. It does not know whether the package is widely used, whether anyone still maintains it, or whether the vulnerable feature is turned on by default. That information exists, but it is scattered across package registries, repositories and security-practice scanners [4–7].

We asked whether combining these public signals into one transparent score ranks vulnerabilities closer to expert judgment than any single signal does. Section 3 states the question and the pre-registered test. Sections 4–8 describe the cases, signals, scoring, expert ratings and evaluation. Section 9 reports the held-out result and Section 10 the analyses we ran after seeing it. Sections 11–13 cover the system, the design decisions and where we departed from the proposal; Sections 14 and 15 cover limitations and future work.

## 2. Background and related work

**Vulnerability records.** OSV [4] aggregates advisories for open-source packages, including the Python Packaging Advisory Database (PYSEC) and the GitHub Advisory Database (GHSA) [5]. One bug often has three records (a CVE, a GHSA and a PYSEC entry) that OSV links as aliases. Each record carries a description, affected and fixed version ranges, references to the fix, and usually a CVSS vector.

**Severity and prioritization.** CVSS [9] scores a vulnerability from eight base metrics: attack vector, attack complexity, privileges required, user interaction, scope, and the loss of confidentiality, integrity and availability. The score is a fixed formula of those choices, so many bugs share the same value (9.8 is the most common critical score). EPSS [10] estimates the probability that a CVE is exploited within 30 days, from a model trained on observed exploitation; daily scores exist only from April 2021. SSVC [11] turns a few judgments (exploitation status, exposure, impact on the mission) into a recommended action instead of a number. Our reviewers' "exposure" question is close in spirit to SSVC's.

**Project-level signals.** The OpenSSF Criticality Score [6] ranks projects by how much the ecosystem depends on them, using dependents, commit frequency and release recency. The OpenSSF Scorecard [7] checks a repository's security practices, such as code review and branch protection. Both rank projects, not individual vulnerabilities. We reuse the same kinds of signals to rank vulnerabilities.

**Ecosystem studies.** Zimmermann et al. [12] showed for npm that a few packages reach most of the ecosystem and that unmaintained packages keep vulnerable code in use for years. That finding is the reason the proposal assumed that lower maintainer activity raises priority. PyVul [13] provides 1,157 developer-verified Python vulnerabilities and shows that PyPI is a large, well-documented ecosystem to study.

**Where this project sits.** Most prior work scores either the bug (CVSS, EPSS) or the project (Criticality Score, Scorecard). We combine both for each vulnerability and test the combination against each signal alone on held-out cases rated by people who never saw the signals. In the terms of the course, this is work in the adaptation pillar of machine programming [8]: automating a decision about existing software, here the triage step before any fix.

## 3. Research question and hypothesis

**Question.** Does a transparent score that combines public signals rank Python vulnerabilities for fixing better than any single signal alone?

**Hypothesis.** Combining severity, project reach, maintainer activity, security practices, vulnerability history and community votes ranks issues closer to expert judgment than CVSS alone, reach alone or votes alone.

We fixed the test before seeing any held-out rating. The primary metric is nDCG@10 against the reviewers' Priority ratings on the held-out cases, with the combined score compared to each single-signal baseline using paired bootstrap intervals. The weights are chosen on development cases only, from six candidate settings fixed before any rating existed, and frozen under a git tag that the code checks before it will load held-out ratings. We said in advance that a single signal matching the combination would count as a valid answer, and that is what happened.

## 4. Cases

Each case is one historical, already-fixed vulnerability in one PyPI package. We used only public, fixed bugs so that nothing in the project could expose a live vulnerability.

**Candidates.** `fim candidates` downloads every PyPI record in OSV and keeps advisories that have a CVSS vector, a fixed version and a GitHub repository, and that were disclosed between 2018 and mid-2025. It merges records that describe the same bug under different IDs. This left 2,532 candidates across about 700 projects.

**Filters.** We dropped three kinds of advisory whose signals would not describe the situation at disclosure:

- *Backfilled advisories.* Some old CVEs were first published in OSV or NVD years later (CVE-2013-1895 is recorded as published in 2020), so their recorded disclosure date is wrong.
- *Packages with no PyPI release before disclosure,* for example a C-library CVE attached to Python bindings published later.
- *Repositories without OpenSSF Scorecard data.* In a first draw, 15 of 40 repositories had none, which would have left the security-practices signal missing for over a third of the cases.

The disclosure date is the earlier of OSV's `published` date and NVD's publication date, since triage starts at the first public notice.

**Pool and strata.** `fim select` drew a pool of 80 with a fixed seed (329), at most two per project. A purely random draw can make any ranking look good, because anyone ranks an obvious critical above an obvious minor. So `fim stratify` kept the 12 cases whose severity disagreed most with reach, maintainer activity or history (computed from leakage-safe signals, never from ratings), plus 28 random ones. Each case keeps its `stratum` label.

**Split.** Whole projects were assigned to development (about a third) or held-out, so no project's signals appear in both. `fim/cases.py` checks this on every load.

**Team review.** The team checked every case on a shared review page, kept 30 and replaced 10. Affected and fixed versions now come from the advisories, every branch included. The list was frozen as `data/cases.csv`.

| | Development | Held-out | All |
| --- | --- | --- | --- |
| Cases | 14 | 26 | 40 |
| Projects | 12 | 21 | 33 |
| Conflict / representative | split across both | split across both | 12 / 28 |

The cases were disclosed between 2018 and 2025, most of them in 2022–2024 (28 of 40). CVSS ranges from 2.3 to 9.8 with a median of 7.4, and only 21 distinct values occur across the 40 cases. Downloads in the 30 days before disclosure range from 203 to 180 million, with a median of about 189,000. The packages include web frameworks (aiohttp, djangorestframework, flask-appbuilder), infrastructure (apache-airflow, celery, ironic, neutron), developer tools (poetry, pipreqs, vyper) and security libraries (authlib, keylime).

## 5. Signals

A signal is included only if it meets four criteria: it is public and free for any PyPI package, so the method works for volunteer maintainers; it can be measured as of the disclosure date, or is clearly flagged when it cannot; it covers a part of priority no other signal covers; and it can be explained to a maintainer in one sentence.

Following Prof. Goju's feedback, each signal is named as a noun for what it measures (severity, not "high severity"). Whether a higher or lower value raises priority is recorded separately as the measure's `direction` in `fim/signals.py`, so an ablation can flip or drop a direction without renaming anything.

| Signal | Measure | Source | Measured as of disclosure? | Raises priority when | Question it answers |
| --- | --- | --- | --- | --- | --- |
| Severity | CVSS base score (v3 preferred, then v4, then v2) | OSV / GHSA advisory vector | Yes | higher | How bad is the bug if exploited? |
| Reach | Downloads in the 30 days before disclosure | PyPI downloads dataset, BigQuery | Yes | higher | How many people are exposed? |
| Reach | Dependent packages of the default version | deps.dev | No, current snapshot | higher | |
| Maintainer activity | Commits on the default branch in the 90 days before disclosure | Local clone of the repository | Yes | lower | Will anyone ship a fix soon? |
| Maintainer activity | Days since the last release before disclosure | PyPI JSON API | Yes | higher | |
| Security practices | Mean of four Scorecard checks: Code-Review, Security-Policy, Branch-Protection, Token-Permissions | OpenSSF Scorecard API | No, latest snapshot | lower | Is the project likely to catch and contain problems? |
| Vulnerability history | Earlier advisories for the package, aliases counted once | OSV | Yes | more | Is this a repeated target? |
| Community votes | Net up/down votes with explanations | Vote form | No, collected later | higher | What do people see that the metrics miss? |

Some measurement choices need a reason:

- **30 days of downloads before disclosure** reflects exposure at the moment of triage, not after the news spread.
- **Commits come from a blobless bare clone** rather than the GitHub API. The clone keeps every commit but no file contents, is exact for any date, and avoids rate limits.
- **Dependents use the package's default version.** deps.dev counts a version's dependents only when their requirements currently resolve to it, so an old pre-disclosure version of an active package shows almost none (llama-index showed 0 in a trial). That would measure how outdated the version is, not reach.
- **Four Scorecard checks.** `Maintained` duplicates maintainer activity. Checks that are rare in small projects, such as Fuzzing and CII-Best-Practices, would mostly measure project size.

**Two views.** Dependents, Scorecard and votes cannot be measured as of disclosure, so they carry hindsight. The **primary view**, which gives the headline result, uses only the five measures taken exactly as of disclosure: CVSS, downloads, commits, days since release and earlier advisories. The **full view** adds the other three and is reported separately. Weights are tuned on the primary view.

**Signals we considered and left out.**

| Candidate | Why it is not a core signal |
| --- | --- |
| EPSS | Daily scores start in April 2021, so older cases cannot be measured as of disclosure. It is also a trained model, not a transparent signal. Used only in a post-hoc comparison. |
| CISA KEV catalogue | Lists very few PyPI vulnerabilities, so it is nearly always empty. |
| GitHub stars | Overlaps with downloads and is easy to inflate. |
| Public exploit availability | Sparse for Python packages and hard to date. |
| LLM judgments | Not transparent or reproducible as a score input. The proposal kept them as an optional summary layer. Section 10 tests one as a signal after the fact. |

Together the included signals cover the factors established frameworks use: impact (CVSS), exposure (SSVC) and project health (Criticality Score, Scorecard).

## 6. Scoring

**Normalization.** Each measure's values are ranked across the cases being scored, with ties sharing the average rank, and rescaled to 0–1 so that 1 is the most urgent end. Measures where a lower value raises priority are flipped. We chose ranks over the proposal's log scale with min–max rescaling for three reasons. Downloads span six orders of magnitude, and ranks keep one huge count from drowning out the other signals. Ranks put CVSS points, days and commit counts on one scale without choosing a log base or clipping rule. And ranks are easy to explain: "this package is in the top 10% of cases for downloads". The min–max rule is still implemented, and `fim tune` compared both on development cases.

**Weights.** Weights are set per signal group and split equally among the group's measures. That gives six knobs instead of eight, which lowers the risk of overfitting 14 development cases. The score is the weighted mean of the normalized measures, which makes it a weighted rank aggregation.

**Missing values.** A missing measure's weight is shared among the case's other measures in proportion to their weights, which treats the value as unknown rather than average. None of the 40 study cases has a missing value in the primary view, so this rule matters only in the demo.

**Frozen weights.** Severity 3, and 1 each for reach, maintainer activity, security practices, vulnerability history and community votes. In the primary view, security practices and votes have no measure and drop out, so the effective shares are CVSS 50%, downloads 17%, earlier advisories 17%, commits 8% and days since release 8%.

**Worked example.** C018 is a JWT algorithm-confusion flaw in authlib that lets anyone with the public key forge tokens. Among the 26 held-out cases:

| Measure | Raw value | Rank (1 = most urgent) | Rescaled | Weight | Contribution |
| --- | --- | --- | --- | --- | --- |
| CVSS base score | 7.4 | 16 | 0.40 | 0.500 | 0.200 |
| Downloads, 30 days before | 10.4 M | 6 | 0.80 | 0.167 | 0.133 |
| Commits, 90 days before (fewer = more urgent) | 26 | 5 | 0.84 | 0.083 | 0.070 |
| Days since last release | 5 | 11 | 0.56 | 0.083 | 0.047 |
| Earlier advisories | 0 | 15 | 0.22 | 0.167 | 0.037 |
| **Score** | | | | | **0.487** |

That score places C018 16th of 26, as does CVSS alone. The reviewers placed it 2nd, because the flaw works under default use of the library. None of the five measures records that.

## 7. Ground truth: expert ratings

**Reviewers.** Two outside reviewers (R1 and R2 in all files) with security or open-source maintenance experience rated every case. Neither built the prototype. They worked independently, did not discuss cases until both had submitted, and were asked not to use search engines or AI assistants. Rating took about six hours each, in two or three sessions.

**What they saw.** Each reviewer got an offline HTML packet with the cases in a random order under neutral codes. For each case it showed the package name and its one-line PyPI description, the advisory title and full text, the CWE weakness name, the affected and fixed versions, the disclosure date and a link to the fix. It removed everything our score uses or that would give away the severity: CVSS scores, vectors and labels such as "CRITICAL"; advisory IDs; links to sites that display scores (NVD, cve.org, OSV, Snyk, huntr); downloads, dependents, stars, Scorecard results, commit counts, release dates and earlier advisories; and our scores and ranks. `tools/packets/redact.py` does the removal, and the mapping from neutral codes back to cases stays with the team.

**Why the rubric looks the way it does.** If reviewers rated cases from the same numbers our score uses, our score would agree with them by construction. So the headline question is a decision, not a measurement: how urgently should a team that depends on this package fix it this week? The supporting questions are about the bug, not the package's statistics. "Exposure" asks whether the vulnerable feature is commonly used and on by default, not how many people download the package. The full rubric is in Appendix A.

**Pilot.** Both reviewers rated the same five development cases first. Two gaps of two or more points led to three clarifications. A Vyper compiler bug got Priority 3 and 5, because the "codebase that depends on this package" framing fits a compiler poorly; the question now says to picture the projects built with a tool. A username-enumeration bug got Impact 5 and 2, because the anchors didn't say whether to count follow-on attacks; the question now asks for the direct outcome only. And one pilot sheet came back with no notes, so the packet now asks for a note on every case. The rubric was frozen on November 17, 2026. The pilot ratings are kept apart in `data/labels/pilot/` and are never read by the pipeline; all five cases were rated again in the full round.

**From ratings to ground truth.** A case's relevance is the mean of the two reviewers' Priority ratings (1–5). Impact, Exploitability and Exposure are not folded into it; they support the error analysis. "High priority" means relevance of 4 or more. Agreement is measured with quadratic-weighted Cohen's kappa on Priority.

**Agreement.** Kappa was 0.79 on development cases and 0.73 on held-out cases, and no case had a Priority gap of two or more. That is substantial agreement for a 1–5 judgment scale. The reviewers used the top of the scale rarely: among the 26 held-out cases, only two averaged 4 or more (C029 nvflare at 5.0 and C018 authlib at 4.5). Across all 40 cases the mean Priority was 2.94.

## 8. Evaluation protocol

**Tuning.** `fim tune` scored the six candidate settings in `configs/weight_candidates.yaml`, fixed before any rating existed, on the 14 development cases, and kept the best by nDCG@10, with equal weights winning ties. Keeping the list short was deliberate: every extra candidate is another chance to fit noise in 14 cases.

**Freeze.** The chosen `configs/weights.yaml` was committed and tagged `weights-frozen` (commit `d9dca5e`). `fim/guard.py` refuses to load held-out ratings unless that tag exists and the weights file matches it, so the rule is enforced by code rather than by memory.

**Metric.** nDCG@10 [16] asks whether the cases the reviewers rated most urgent appear near the top of a ranking, which matches how a maintainer works down a list. We use linear gain (relevance − 1), so a case rated 1 adds nothing; the exponential gain common in web search would let one or two 5s dominate a 26-case list. The discount is the usual 1/log2(position + 1), and the ideal ordering sets the scale. Two secondary metrics were planned: the number of high-priority cases in the top 10, and reviewer agreement.

**Comparisons.** The combined score was compared with CVSS alone, reach alone (downloads alone in the primary view), community votes alone and a random ordering, which gives the floor. Each signal group was also removed in turn (ablations).

**Uncertainty.** We used a paired bootstrap over cases: 2,000 resamples with replacement, each scoring both rankings on the same resampled cases. We report the observed difference with the 2.5th and 97.5th percentiles of the resampled differences, and the share of resamples in which the combined score was ahead. With 26 cases, intervals say more than p-values would.

**Stability.** Every group weight was multiplied by a random factor between 0.75 and 1.25, 1,000 times, without looking at any rating. A case that lands in the top 10 in 20–80% of runs is flagged unstable.

**Ties.** The pre-registered nDCG@10 breaks equal scores by case ID. CVSS gives the same score to many cases, so after the freeze we also computed a tie-averaged nDCG, the exact expected value over every order of the tied cases [17]. Both are reported; the headline uses the pre-registered metric.

## 9. Results

### 9.1 Tuning on development cases

| Candidate setting | nDCG@10, 14 development cases |
| --- | --- |
| **Severity-heavy (severity 3, others 1), chosen** | **0.778** |
| Severity-reach-heavy | 0.637 |
| Project-health-heavy | 0.625 |
| Equal weights (rank) | 0.590 |
| No votes | 0.590 |
| Equal weights (min–max) | 0.580 |

Severity-heavy won 98% of 2,000 bootstrap resamples of the development cases. On the same cases, however, CVSS alone scored 0.915. Downloads correlated negatively with the reviewers (Spearman −0.73), as did earlier advisories (−0.44) and commits (−0.24); release age was near zero (+0.04). Adding a "CVSS only" candidate after seeing this would have fitted 14 cases, so we froze the pre-registered winner and let the held-out comparison test it.

### 9.2 Held-out comparison (headline)

Primary view, 26 held-out cases, pre-registered metric:

| Ranking | nDCG@10 | Combined minus this [95% CI] | P(combined better) |
| --- | --- | --- | --- |
| **Combined score** | **0.747** | | |
| CVSS alone | 0.785 | −0.03 [−0.12, +0.04] | 0.18 |
| Downloads alone | 0.614 | +0.15 [−0.08, +0.40] | 0.88 |
| Combined without severity | 0.590 | +0.16 [−0.10, +0.39] | 0.89 |
| Combined without reach | 0.845 | −0.06 [−0.14, +0.03] | 0.10 |
| Combined without maintainer activity | 0.835 | −0.04 [−0.14, +0.09] | 0.24 |
| Combined without vulnerability history | 0.715 | +0.02 [−0.09, +0.12] | 0.70 |
| Random ordering (expected) | 0.678 | | |

The combined score did not beat CVSS alone; neither is clearly better than the other. Averaged over tie orders, CVSS scores 0.775 and the conclusion is the same. Removing one held-out case at a time changes the absolute values by up to about 0.06 but never makes the combined score clearly better or worse than CVSS.

**Downloads point the wrong way.** Ranking by downloads alone fell below random, and removing the reach group gave the best ranking among the pre-registered ablations (0.845). The same direction appeared on development cases, so it replicated rather than appearing once by chance.

The full view, which adds the snapshot signals, scored 0.761 against CVSS 0.785 (difference −0.01 [−0.08, +0.06]). Votes were not collected, so "votes alone" and "without votes" carry no information.

The secondary top-10 metric turned out uninformative: only two held-out cases had relevance of 4 or more, so every ranking got 1. Stability was good: 8 of the top 10 cases stayed there in nearly every perturbed run, two were unstable (sentry-sdk and pillow), and the mean rank spread was 2.8 places. The weak result comes from what the signals measure, not from the exact weights.

### 9.3 Where the score and the reviewers disagree

The four cases we ranked much higher than the reviewers did:

| Case | Package | Our rank | Reviewers' rank | CVSS | What the reviewers' notes say |
| --- | --- | --- | --- | --- | --- |
| C040 | poetry | 4 | 19 | 9.8 | Code execution, but Windows-only and needs a file planted in the project directory |
| C038 | luigi | 8 | 23.5 | 8.8 | CSRF that leaks only task metadata, from a scheduler that usually runs internally |
| C036 | pillow | 10 | 23.5 | 7.5 | ReDoS that needs attacker-controlled color strings, which few applications accept |
| C024 | sentry-sdk | 10 | 23.5 | 7.6 | Needs a non-default combination of settings and leaks only to people with Sentry access |

The four we ranked much lower:

| Case | Package | Our rank | Reviewers' rank | CVSS | What the reviewers' notes say |
| --- | --- | --- | --- | --- | --- |
| C018 | authlib | 16 | 2 | 7.4 | Anyone with the public key can forge tokens under default use |
| C020 | dbt-core | 24 | 5 | 3.2 | Access tokens written into a lock file that teams commit; also forces token rotation |
| C032 | ironic | 25 | 12.5 | 5.3 | Missing checksum checks let a tampered image reach bare-metal nodes |
| C031 | ceilometer | 26 | 12.5 | 4.0 | Service credentials written to logs at default verbosity |

Three patterns run through these cases.

1. **Preconditions and defaults.** Every over-ranked case had a high CVSS score, because CVSS rates the worst case, but needed a non-default setup, a specific platform or unusual input. Across the cases with the largest gaps, reviewer Exposure averaged 3.0 for over-ranked cases and 3.8 for under-ranked ones. CVSS correlates with the reviewers' Exposure ratings at only +0.06 (R1) and +0.23 (R2).
2. **Secrets and identity.** Three of the four under-ranked cases leak credentials or forge identity. CVSS scored them moderately, but reviewers saw a high practical cost: rotating tokens, cleaning logs, trusting forged logins.
3. **Popularity is not urgency for the team that has to fix it.** The rubric asks how urgent the fix is for a project that already depends on the package, so how many other people use it does not enter the answer. Downloads lifted pillow and sentry-sdk and pushed down small infrastructure projects such as ceilometer and ironic.

The reviewers' Priority followed Exploitability (Spearman +0.49 for both reviewers) and Exposure (+0.42 / +0.55) more than Impact (+0.31 / +0.41).

### 9.4 Checks requested in the proposal feedback

Classmate reviewers asked for four things. All four use the frozen pipeline; the last three are post-hoc.

1. **A worked example.** See Section 6.
2. **Missing data.** No study case has a missing value, so we used an advisory from the demo: GHSA-248v-346w-9cwc, the removal of a root certificate from certifi, which has no CVSS score. With the severity weight redistributed, it ranks first among the 40 study cases, mostly because certifi is downloaded more than any study package. If its CVSS were at the least urgent end it would rank 29th; at the most urgent end, 1st. One heavy missing measure makes the position nearly meaningless, so the demo now shows this range ("could be #1–#29") whenever a measure is missing.
3. **Is "less active means more urgent" supported?** Varying only the maintainer-activity weight from 0 to 3, in both directions, the held-out score is best at weight 0 in either direction (0.835). Development cases mildly favour the opposite direction at high weights, and held-out cases contradict it. The data do not support the assumption. This does not contradict Zimmermann et al. [12]: they measured how long unmaintained packages stay exposed across an ecosystem, while our reviewers judged how urgent one bug is for one team.
4. **Does the score push small projects down?** Splitting all 40 cases at the median downloads (188,570 a month), the combined score ranks the smaller half about a fifth of the list lower than the larger half, relative to the reviewers: +0.19 [−0.04, +0.41]. CVSS alone shows almost no gap (+0.03), and removing reach shrinks it to +0.07. The reviewers actually rated the smaller half slightly more urgent (mean Priority 3.23 against 2.65). The interval includes zero, but the direction matches the disagreement analysis.

### 9.5 What the result means

Our score answers "which vulnerabilities affect the most people, in the projects that look least healthy?" The reviewers answered "how urgent is this bug for a team that uses the package?" On that question severity carries most of the signal, the package-level signals add nothing, and downloads hurt. CVSS itself is a weak predictor (Spearman +0.22 on held-out cases) because it does not encode whether the vulnerable path is active by default. This is a null result for the hypothesis, and it locates the gap precisely: the information is about the bug's exposure, and it is written in the advisory text, not in any structured field we collected.

## 10. Post-hoc analyses

Everything in this section was designed after the held-out results were seen, by the same people. None of it changes the frozen result, and none of it can confirm that a new score beats CVSS; that needs new cases. All of it uses the tie-averaged metric, on which CVSS scores 0.775 on held-out cases and 0.757 on all 40. Full tables are in [RESULTS.md](RESULTS.md).

**Re-weighting does not help.** We scored 2,851 distinct weightings of the five primary measures (each weight 0, ½, 1, 2 or 3). Tuned on the 14 development cases and scored once on held-out, the best weighting (CVSS 3, commits 1) reached 0.744, the same as the frozen weights. In a nested check, tuning on one project-disjoint half of all 40 cases and scoring on the other half, tuned weights trailed CVSS by 0.07 and beat it in only 18% of 500 splits. Choosing the best weighting directly on the held-out cases gives 0.883, but only 9% of weightings beat CVSS at all, and the winner leans on two measures that pointed the wrong way on development cases. That number is overfitting, not a result.

**Bug-level structured signals help a little at most.** We added three measures aimed at the bug rather than the package: the CVSS exploitability sub-score, EPSS within 30 days of disclosure (a small recorded look-ahead) and a consequence tier for the CWE weakness type. The best combination of all four bug-level measures scored 0.836 on held-out cases (+0.06 [−0.06, +0.12]). Picking the best variant on one half of the cases and testing on the other gave +0.01 [−0.08, +0.09]. The new measures track what they were meant to (exploitability sub-score with the reviewers' Exploitability, +0.51; CWE tier with Impact, +0.56), but not what drove Priority. No public structured field records whether a feature is on by default.

**An LLM reading the advisory text.** Because the missing information is in the text, we gave an LLM the same blinded case card the reviewers saw and the same rubric. The rankings and their weights were fixed in code before the first call. Our main model is the open-weight **gpt-oss-120b**, so that anyone can rerun the result; we ran it at medium reasoning effort with three runs per case, and then, as a follow-up fixed before it was run, at high effort with five runs. **Claude Opus 5.5**, a closed model, is the comparison. Held-out results:

| Ranking | gpt-oss-120b, high effort | gpt-oss-120b, medium effort | Claude Opus 5.5 |
| --- | --- | --- | --- |
| CVSS alone | 0.775 | 0.775 | 0.775 |
| LLM Priority alone | 0.907 (+0.13 [+0.01, +0.25]) | 0.879 (+0.10 [−0.03, +0.26]) | 0.956 (+0.18 [+0.04, +0.32]) |
| CVSS + LLM Exposure | 0.857 (+0.08 [+0.02, +0.18]) | 0.799 (+0.02 [−0.05, +0.12]) | 0.876 (+0.10 [+0.002, +0.17]) |
| Our signals + LLM Exposure | 0.890 (+0.11 [+0.003, +0.23]) | 0.760 (−0.02 [−0.11, +0.11]) | 0.883 (+0.11 [+0.01, +0.20]) |
| Our signals + LLM Priority + LLM Exposure | 0.932 (+0.16 [+0.03, +0.24]) | 0.863 (+0.09 [−0.04, +0.20]) | 0.950 (+0.17 [+0.06, +0.27]) |

With more reasoning and five averaged runs, the open-weight model comes close to Claude on held-out cases, and its exposure rating helps where at medium effort it did not. Splitting the full method's gain over a random order into exact Shapley shares, the LLM ratings account for 88% with gpt-oss at high effort (87% with Claude), CVSS for about a quarter, and our package signals for −13% (−14% with Claude): they make the ranking slightly worse.

Three caveats limit this result. First, on all 40 cases the open-weight rankings are only slightly ahead of CVSS and every interval includes zero (LLM alone 0.847 against 0.757), so its held-out gain rests on a few cases; Claude stays ahead on all 40 (0.930). Second, the models may remember these public cases: gpt-oss at high effort said it recognized 26 of the 40, and on the 14 it did not recognize it barely beats CVSS (Spearman +0.50 against +0.45); Claude said it recognized 27, and kept its edge on the other 13, a small sample resting on the model's own report. Third, "LLM Priority" answers the very question that defines relevance, so it behaves like a third reviewer rather than a signal on equal terms with CVSS. Claude also rates like one (kappa 0.81 and 0.83 with the reviewers, against 0.73 between them); gpt-oss orders the cases well but rates about a point too urgent (kappa about 0.2), which does not affect the rankings, since they use only its order.

Before running anything else, we fixed three follow-up runs and committed to reporting all of them: the high-effort gpt-oss run above, and two larger open-weight models, DeepSeek-V4-Pro and GLM-5.3. The last two have not been run, because the hosting account had no credit; [RESULTS.md](RESULTS.md) will report them when they are.

**GitHub reactions are not a stand-in for votes.** Since community votes were not collected, we counted reactions and comments on each bug's linked GitHub issues and pull requests, including the pull requests behind linked fix commits. 26 of 40 cases have such a thread, but only 4 received any reaction, even counting to the present day. Security fixes are usually reviewed privately and merged quietly. Net reactions were unrelated to Priority (Spearman +0.03).

## 11. System

The system is a batch pipeline in Python, run as the `fim` command, plus one-off team tools and a live demo.

```
 OSV / GHSA   PyPI BigQuery   deps.dev   git clone   Scorecard
     │              │             │           │           │
     └──────────────┴─────────────┴─────┬─────┴───────────┘
                                        ▼
                 fetchers in fim/collect/, every response cached in data/raw/
                                        ▼
                   feature table (data/features.parquet), as of disclosure
                                        ▼
            rank-normalize and score (fim/score.py, configs/weights.yaml)
                    │                                   ▲
                    ▼                                   │
         ranked feed and demo              evaluation harness  ◄── blind reviewer ratings
         (fim feed, fim demo)              (fim evaluate)            (data/labels/)
```

**Commands.** `fim candidates`, `select` and `stratify` build the case list; `fim features` collects signals; `fim tune` chooses weights on development cases; `fim evaluate` and `fim stability` run the held-out comparison; `fim feed` writes a static ranked page; `fim demo` starts a local web page. The team tools in `tools/` build the review page and the reviewer packets, file returned rating sheets, and run the post-hoc analyses.

**Rules enforced in code.**

| Rule | Where |
| --- | --- |
| No measurement dated after disclosure; the build stops if one appears | `fim/features.py`, tested in `tests/test_guardrails.py` |
| No project in both splits | `fim/cases.py` |
| Held-out ratings cannot be read until the weights are frozen and tagged | `fim/guard.py` |
| Reviewers never see CVSS, IDs or any signal | `tools/packets/redact.py` |
| Snapshot signals stay out of the headline view | `fim/signals.py` (`VIEWS`) |

**Caching and reproducibility.** Every web response is cached under `data/raw/` with its fetch time, so a rerun uses the same data and needs no network. LLM responses are cached per model, provider, reasoning effort, prompt version, case text and run. There are 100 automated tests covering normalization, metrics, the guardrails, redaction, the demo and the post-hoc measures.

**Evidence summaries.** The proposal's optional layer is built: `python -m tools.summaries.build` asks gpt-oss-120b to summarize each case for a maintainer from the advisory and our signal values, and to list every factual claim with its source (a verbatim quote from the advisory, or a signal value). Code, not another model, then checks each claim: quotes must appear in the advisory, cited values must match the data, and every number in the summary must appear in the evidence. The ranked feed shows each summary with the result. Of 287 claims in 32 summaries, 285 checked out, and 30 summaries were fully verified; both failures were quotes that did not appear word for word in the advisory. The other 8 summaries were held back by the provider's daily token limit. The summaries explain the ranking and never change it.

**Demo.** `fim demo` opens a local page where a user pastes advisory IDs, `package==version` pins or GitHub repository links. It finds the matching advisories, measures every signal today, and places each value on a percentile ruler built from the 40 study cases, so a new input is scored on the same scale the study used. It shows four orders (CVSS only, our score, the LLM only, and our score plus the LLM's exposure rating), what drove each position, and, when a measure is missing, the range of positions the case could take. The LLM reader can be the open-weight gpt-oss-120b or Claude; each model's ratings are placed among that same model's ratings of the 40 study cases.

A second page ranks **raw GitHub issues**, which is the situation the proposal starts from: new reports that have no advisory and no CVSS score yet. For each issue or pull request it reads the title and text from GitHub, redacts severity statements as the reviewer packets did, and asks an open-weight model (gpt-oss-120b) or Claude to rate it with the reviewers' rubric, told that the report is unreviewed. It then ranks the issues with our signals plus the model's Priority and Exposure, and places each one on the 40-case scale using the same model's ratings of the study cases. Two properties matter for how a maintainer should read it. Issues from one package share every package-level signal, so within one project the order comes entirely from the model's reading. And this mode has not been evaluated against reviewers: the study rated published advisories, not raw reports.

**Third-party services.** All signal sources are free and need no special access, which was a selection criterion.

| Service | What we use it for | Access |
| --- | --- | --- |
| OSV API and its PyPI data export | Advisories, CVSS vectors, disclosure dates, aliases, earlier advisories, fix references | Free, no key |
| GitHub Advisory Database | GHSA records, through OSV | Free |
| PyPI JSON API | Release dates, repository links, package descriptions | Free, no key |
| PyPI downloads on Google BigQuery (`bigquery-public-data.pypi.file_downloads`) | Downloads in the 30 days before disclosure | Free tier of a Google Cloud project |
| deps.dev API | Dependent packages (full view only) | Free, no key |
| OpenSSF Scorecard API | Security-practice checks (full view only) | Free, no key |
| GitHub | Repository clones for commit counts; REST API for the reactions analysis | Free; a token raises rate limits |
| FIRST EPSS API | Exploitation probability (post-hoc only) | Free, no key |
| MITRE CWE list | Weakness names shown in the reviewer packets | Free download |
| Groq | Hosted open-weight gpt-oss-120b: the main LLM rater, the evidence summaries and the demo (post-hoc) | Free tier: 8,000 tokens a minute, 1,000 requests and 200,000 tokens a day |
| Anthropic API | Claude Opus 5.5, the closed comparison rater (post-hoc) | Paid API key |
| OpenRouter | Hosted DeepSeek-V4-Pro and GLM-5.3 (post-hoc follow-ups) | Paid, pay per token |

The case review page and the shared plan were hosted as private claude.ai pages for the team.

## 12. Decisions and trade-offs

| Decision | Alternative | Why we chose it | What it costs |
| --- | --- | --- | --- |
| Python packages only | Several ecosystems, or npm | PyPI publishes every download in a public dataset, so reach can be measured before disclosure; verified cases exist [13]; one ecosystem keeps "reach" comparable; npm is already well studied [12] | Results may not hold elsewhere |
| 40 cases | 60 | Rating is the bottleneck: 40 cases took about six hours per reviewer, 60 would have taken nine | Intervals of about ±0.1 on nDCG@10 |
| Split by project | Random split of cases | A project's downloads, history and Scorecard would otherwise leak from tuning into testing | Fewer independent projects per split |
| 12 conflict cases + 28 random | Random draw only | A random draw makes every method look good; conflict cases test whether combining signals matters | The sample over-represents disagreements; the stratum label allows a split analysis |
| Only repositories with Scorecard data | Allow missing Scorecard | Otherwise security practices would be missing for over a third of cases | The sample leans toward larger projects |
| Measure everything as of disclosure | Use current values | Today's values contain hindsight that a maintainer at disclosure did not have | Dependents and Scorecard have no history, so they leave the headline view |
| Rank normalization | Log scale and min–max | Heavy-tailed counts, mixed units, easy to explain | Ranks discard how far apart values are |
| Weights per group, split equally inside | One weight per measure | Fewer knobs, less overfitting on 14 cases | Cannot express that one measure in a group matters more |
| Six candidate settings, fixed in advance | A grid search on development cases | Each extra setting is another chance to fit noise | The best setting may not be in the list; Section 10 shows a grid would not have helped |
| Froze the pre-registered winner although CVSS alone was better on development cases | Add "CVSS only" as a candidate after seeing the ratings | Changing the rules after seeing data defeats the held-out test | The frozen score started at a known disadvantage |
| Redistribute missing weight | Fill with the median | A missing value is unknown, not average | A case with one heavy measure missing gets an unreliable position, which the demo now shows as a range |
| Relevance = reviewers' holistic Priority | Combine impact, breadth and urgency, as proposed | A "breadth" rating made from download counts would agree with our score by construction | Priority mixes several judgments into one number |
| Hide every signal from reviewers | Show the full advisory | Reviewers who saw CVSS might anchor on it | Reviewers still recognize famous packages, which we accept as expert knowledge |
| nDCG@10 with linear gain | Exponential gain, or Spearman over the whole list | Maintainers work from the top; linear gain keeps a few 5s from dominating | With only two cases rated 4 or more, those two carry most of the metric |
| Paired bootstrap intervals | p-values | Honest uncertainty with 26 cases | Wide intervals: most comparisons are inconclusive |
| Weights locked by a git tag checked in code | A team agreement | Nobody has to remember the rule | None |
| An LLM as a post-hoc signal, with an open-weight model first and a closed model as the comparison | Keep LLMs out entirely, as planned | The disagreement analysis pointed at information that only exists in the text | Post-hoc, possible memorization, less transparent than a formula |

## 13. Deviations from the proposal

| Proposal | What happened | Why |
| --- | --- | --- |
| Weights frozen at the October 27 checkpoint | Frozen on November 26 | Human labelling was the critical path, as the plan expected. The pipeline was complete by November 10; the rubric was piloted and frozen on November 17, and the ratings came back the following week |
| Ratings of impact, breadth of exposure and urgency, combined into relevance | One holistic Priority rating defines relevance; Impact, Exploitability and Exposure support the error analysis | A breadth rating based on popularity would agree with our reach signal by construction |
| Community votes as a signal and a baseline | Not collected | Recruiting voters with explanations for 40 cases did not fit beside two six-hour rating sessions; the code still supports votes |
| Log scaling with min–max rescaling | Rank normalization by default, min–max kept as a candidate | Prof. Goju's feedback, and the heavy-tailed counts |
| 40–60 cases | 40 | Rating time |
| LLM only as an optional summary layer | Summaries built as planned, with an open-weight model and a code check of every claim (Section 11); LLM ratings also tested as a post-hoc signal (Section 10) | The held-out result showed the missing information is in the advisory text |

## 14. Limitations

- **Small sample.** 26 held-out cases give intervals of about ±0.1 on nDCG@10. Most comparisons, including the headline, are inconclusive in either direction.
- **Compressed ratings.** Only two held-out cases were rated 4 or more, so those two carry most of nDCG@10 and the planned top-10 metric gave every ranking the same value.
- **Two reviewers.** Their agreement is substantial, but two people are a narrow definition of expert judgment, and both answered from the point of view of a team that already uses the package.
- **The rubric's framing favours bug-level signals.** Asking about urgency for one dependent team makes popularity irrelevant by design. A question about the Python ecosystem as a whole might reward reach. We tested one framing.
- **Advisory text is today's version.** 39 of the 40 advisories were edited more than 30 days after disclosure (median 863 days), so reviewers and the LLMs may have read details that were not public at disclosure.
- **Snapshot signals.** Dependents and Scorecard are current values, so the full view carries hindsight.
- **Sample bias.** Requiring Scorecard data leaned the sample toward larger projects.
- **Ties.** CVSS has many tied values, and the pre-registered metric breaks them by case ID. The tie-averaged values agree with the headline but differ in the second decimal.
- **Post-hoc analyses.** Section 10 was designed by people who had seen the results. The LLM results may be inflated by memorization and depend on the model and its settings: clear for Claude on both case sets, and for gpt-oss-120b only on held-out cases and only at high reasoning effort.
- **One ecosystem.** Results may not generalize beyond PyPI.

## 15. Future work

1. **Evaluate raw-issue triage.** The issue page (Section 11) ranks unreviewed reports, but the study only tested published advisories. Rating a set of real security reports from project trackers, before any advisory exists, would test the proposal's motivating scenario directly.
2. **Test the LLM-exposure result on fresh cases.** Rate a new set of vulnerabilities disclosed after the models' training data, freeze the rankings from Section 10 first, and run the comparison once. This is the only way to tell a real effect from memorization and selection.
3. **Make exposure a structured field.** The single most useful piece of information, whether the vulnerable code path is active by default, is buried in prose. A field in the OSV schema for "default configuration affected: yes / no / unknown" would let any tool use it. Until then, extracting it from advisory text with a model and checking each claim against the text is the practical route; the proposal's evidence summaries could do this.
4. **Ask the population question.** A second rubric question, such as "how urgent is this for the Python ecosystem as a whole?", would test reach on what it actually measures.
5. **Collect community votes.** The voting form and the code path exist. Five to ten voters for about an hour each would complete the planned full-view test.
6. **More reviewers and more high-priority cases.** Deliberately including more severe, default-on bugs would spread the ratings and make the top of the ranking more informative.
7. **Historical project signals.** Scorecard publishes historical results in a public dataset; using the snapshot nearest each disclosure would bring security practices into the leakage-safe view.
8. **Other ecosystems.** Repeating the study on npm or Maven would show whether the negative effect of popularity is specific to Python.

## 16. Use of AI tools

As stated in the proposal, AI coding assistants wrote most of the code, and the team reviewed it. We also used Claude Code to run and check the post-hoc analyses and to help draft documentation; every number in this report comes from a script in the repository. The human work was choosing the cases, recruiting and coordinating the reviewers, deciding the protocol, and interpreting the results. The two reviewers rated without AI assistance. The LLM ratings in Section 10 are an experiment, not part of the ground truth.

## 17. Team

| Member | Role |
| --- | --- |
| Adam Royal Johnson | Research and cases; evaluation |
| Christina Farhat | Research and cases; evaluation |
| Uzma Hamid | Prototype lead (pipeline, scoring, demo, reproducibility); research and evaluation |

## References

1. Anthropic. "Project Glasswing: An initial update." May 22, 2026. https://www.anthropic.com/research/glasswing-initial-update
2. The Register. "Open source maintainers are drowning in junk bug reports written by AI." December 10, 2024. https://www.theregister.com/2024/12/10/ai_slop_bug_reports/
3. S. J. Vaughan-Nichols. "FFmpeg to Google: Fund Us or Stop Sending Bugs." The New Stack, November 11, 2025. https://thenewstack.io/ffmpeg-to-google-fund-us-or-stop-sending-bugs/
4. Google. OSV: Open Source Vulnerabilities. https://osv.dev/
5. GitHub. GitHub Advisory Database. https://docs.github.com/en/code-security/concepts/vulnerability-reporting-and-management/github-advisory-database
6. Open Source Security Foundation. Criticality Score. https://github.com/ossf/criticality_score
7. Open Source Security Foundation. OpenSSF Scorecard. https://github.com/ossf/scorecard
8. J. Gottschlich et al. "The Three Pillars of Machine Programming." MAPL, 2018. https://arxiv.org/abs/1803.07244
9. FIRST. Common Vulnerability Scoring System v3.1: Specification Document. https://www.first.org/cvss/v3.1/specification-document
10. J. Jacobs et al. "Exploit Prediction Scoring System (EPSS)." Digital Threats: Research and Practice, 2021. https://doi.org/10.1145/3436242
11. CISA. Stakeholder-Specific Vulnerability Categorization (SSVC). https://cisa.gov/ssvc
12. M. Zimmermann, C.-A. Staicu, C. Tenny and M. Pradel. "Small World with High Risks: A Study of Security Threats in the npm Ecosystem." USENIX Security, 2019.
13. H. Quan et al. "An Empirical Study of Vulnerabilities in Python Packages and Their Detection." MSR, 2026. https://arxiv.org/abs/2509.04260
14. Python Software Foundation. PyPI BigQuery datasets. https://docs.pypi.org/api/bigquery/
15. Open Source Insights (deps.dev). https://deps.dev
16. K. Järvelin and J. Kekäläinen. "Cumulated Gain-Based Evaluation of IR Techniques." ACM TOIS, 2002.
17. F. McSherry and M. Najork. "Computing Information Retrieval Performance Measures Efficiently in the Presence of Tied Scores." ECIR, 2008.

## Appendix A: Reviewer rubric

Frozen on November 17, 2026. The packet shows the same text, from `tools/packets/rubric.yaml`. Reviewers rate every case on a 1–5 scale and are asked to use the whole scale across the 40 cases.

**Q1. Priority** (the grade used for nDCG). *You maintain a large Python codebase that depends on this package. Your team has time for only a few security fixes this week. How urgently should this vulnerability be addressed? If the package is a tool, such as a compiler, picture the projects built with it. Weigh how bad it would be (Impact) against how likely your project is to be affected (Exposure).*

| Score | Anchor |
| --- | --- |
| 5 | Drop everything: fix or mitigate today |
| 4 | Fix this week, ahead of most other work |
| 3 | Schedule within the normal release cycle (weeks) |
| 2 | Fix eventually, when convenient |
| 1 | Little practical risk; could reasonably be accepted |

**Q2. Impact.** *If exploited, how bad is the outcome? Rate the direct outcome of this bug, not follow-on attacks it might help with later.*

| Score | Anchor |
| --- | --- |
| 5 | Remote code execution or full system or data compromise |
| 4 | Significant data exposure, authentication bypass (e.g. logging in as someone else) or privilege escalation |
| 3 | Limited data exposure or integrity loss, or a meaningful denial of service |
| 2 | Minor information leak (e.g. learning which usernames exist), or denial of service needing unusual conditions |
| 1 | Negligible security consequence |

**Q3. Exploitability.** *How easy is it for an attacker to trigger?*

| Score | Anchor |
| --- | --- |
| 5 | Remote and unauthenticated, with no user interaction and a trivial trigger |
| 4 | Remote, but needs low privileges or a common precondition |
| 3 | Needs user interaction, specific input or moderate skill |
| 2 | Needs local access, high privileges or an unusual configuration |
| 1 | Theoretical, or very hard to exploit in practice |

**Q4. Exposure.** *Among projects that use this package, how likely are they to have the vulnerable code path active?*

| Score | Anchor |
| --- | --- |
| 5 | Affects the core feature, on by default; nearly every user is exposed |
| 4 | Commonly used feature, or on by default in common setups |
| 3 | A moderately common, optional feature |
| 2 | A rarely used feature or a non-default configuration |
| 1 | Only an obscure or deprecated code path |

**Q5. Confidence** (1–3): how confident are you in these ratings, given the packet? 3 = confident, 2 = somewhat, 1 = guessing.

**Q6. Notes**, required for every case: one or two sentences on what drove the Priority rating.

Ratings are stored one row per reviewer per case: `case_id, reviewer, priority, impact, exploitability, exposure, confidence, notes`, in `data/labels/ratings.csv` for development cases and `data/labels/sealed/ratings.csv` for held-out cases.

## Appendix B: Reproducing the results

Setup and the full command sequence are in the [README](../README.md). The numbers in this report come from:

| Result | Command | Output |
| --- | --- | --- |
| Tuning | `fim tune` | `configs/weights.yaml` |
| Headline comparison, ablations | `fim evaluate --split heldout` | `data/results_heldout_{primary,full}.csv` |
| Stability | `fim stability --split heldout` | `data/stability_heldout_primary.csv` |
| Disagreements | `python -m tools.analysis.disagreements` | `data/disagreements_heldout_primary.csv` |
| Ties and drop-one-case | `python -m tools.analysis.sensitivity` | `data/sensitivity_heldout.csv` |
| Feedback checks (Section 9.4) | `python -m tools.analysis.feedback` | `data/feedback_*.csv` |
| Weight search | `python -m tools.analysis.weights --llm` | `data/weights_*.csv` |
| Bug-level variants | `python -m tools.analysis.v2` | `data/v2_*.csv` |
| LLM ratings | `python -m tools.analysis.llm [--model … --provider …]` | `data/llm_ratings*.csv`, `data/llm_results*.csv` |
| LLM combinations | `python -m tools.analysis.llm_combos` | `data/llm_combos.csv` |
| Shares of the full method's gain | `python -m tools.analysis.attribution` | `data/attribution.csv` |
| GitHub reactions | `python -m tools.analysis.reactions` | `data/reactions_*.csv` |
| Evidence summaries | `python -m tools.summaries.build`, then `fim feed` | `data/summaries.json`, `feed/index.html` |
