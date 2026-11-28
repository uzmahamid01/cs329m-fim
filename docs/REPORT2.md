# From Identification to Mitigation: Combining Signals to Prioritize Security Issues in Open-Source Python Packages

**Final report.** Adam Royal Johnson, Christina Farhat, Uzma Hamid · CS 329M, Stanford · December 2026

Every number below comes from a script in this repository. The full result tables, with the command that regenerates each one, are in [RESULTS.md](RESULTS.md). The proposal as submitted is in [PROPOSAL.md](PROPOSAL.md).

## Abstract

AI tools now find vulnerabilities in open-source code faster than volunteer maintainers can fix them, so someone has to decide what to fix first. As proposed, we built a transparent score that ranks vulnerabilities in PyPI packages by combining public signals, each measured as of the day the vulnerability was disclosed, and tested it against blind ratings from two outside reviewers on 40 historical cases: 14 to set the weights and 26 held out, split by project. The weights were frozen in git before the held-out ratings were opened.

The combined score did not beat CVSS alone (nDCG@10 0.747 against 0.785; difference −0.03, 95% interval [−0.12, +0.04]). Package popularity pointed the wrong way, and no re-weighting of the signals helped on unseen cases. The cases the score got wrong turned on one thing no structured signal records: whether the vulnerable code path is active in a default setup, which is written only in the advisory text. In a follow-up experiment designed after these results, an open-weight LLM reading the same blinded advisory ranked the held-out cases closer to the reviewers than CVSS did (0.907 against 0.775), and so did a closed model (0.956). That result is exploratory: it did not hold across all 40 cases for the open-weight model, and the models may remember some of these public cases.

## 1. Problem

By May 2026, Anthropic's Claude Mythos Preview had flagged 23,019 candidate vulnerabilities across more than 1,000 open-source projects [1]. Maintainers had already described being overwhelmed by automated reports [2, 3]. Finding bugs is no longer the bottleneck; deciding which to fix first is. That decision is the first step from identification to mitigation.

The common shortcut is to sort by CVSS, the 0–10 severity score attached to most advisories [9]. CVSS describes the bug in isolation and assumes the worst case. The other information a maintainer would want (how widely the package is used, whether anyone still maintains it, its security practices and history) is public but scattered across advisories, package registries and repositories [4–7].

## 2. Hypothesis

> Combining these signals ranks security issues better than any single signal alone.

We stated in advance that a single signal matching the combination would also count as a useful finding. The project automates security triage, the decision before any fix, which places it in the adaptation pillar of machine programming [8].

The test was fixed before any held-out rating was seen: nDCG@10 against expert ratings on held-out cases, the combined score compared with CVSS alone, project reach alone and community votes alone, with paired bootstrap intervals. The proposal defined success as a working prototype, explicit feature definitions and a clear comparison with simpler baselines.

## 3. Related work

| Area | Work | How we use it |
| --- | --- | --- |
| Vulnerability records | OSV [4], GitHub Advisory Database [5] | Source of cases, severity data and earlier advisories |
| Severity and prioritization | CVSS [9] | Main baseline |
| | EPSS [10] | Exploitation likelihood; left out of the score (no history before 2021), tested once post-hoc |
| | SSVC [11] | Decision framework that weighs exposure; our reviewers' Exposure question is close to it |
| Project signals | OpenSSF Criticality Score [6], Scorecard [7] | We reuse these kinds of signals, but rank individual vulnerabilities, not projects |
| Ecosystem studies | Zimmermann et al. [12] | Reach concentrates in a few packages; unmaintained packages stay exposed for years |
| | PyVul [13] | A large, verified set of Python vulnerabilities; motivates the PyPI focus |

Prior work scores either the bug (CVSS, EPSS) or the project (Criticality Score, Scorecard). We combine both for each vulnerability and test the combination against each signal alone, on held-out cases rated by people who never saw the signals.

## 4. System design

### 4.1 Inputs

Each item is one historical, already-fixed vulnerability in one PyPI package, with its advisory, affected versions and disclosure date. Using only public, fixed bugs means nothing in the project exposes a live vulnerability.

### 4.2 Features

Each signal is named as a noun for what it measures, following Prof. Goju's feedback. Whether a higher or lower value raises priority is recorded separately, as each measure's direction in `fim/signals.py`.

| Signal | Measure | Source | As of disclosure? | Raises priority when |
| --- | --- | --- | --- | --- |
| Severity | CVSS base score (v3, else v4, else v2) | OSV / GHSA | yes | higher |
| Reach | Downloads in the 30 days before disclosure | PyPI downloads on BigQuery [14] | yes | higher |
| Reach | Dependent packages | deps.dev [15] | no, current snapshot | higher |
| Maintainer activity | Commits in the 90 days before disclosure | local clone of the repository | yes | lower |
| Maintainer activity | Days since the last release | PyPI | yes | higher |
| Security practices | Mean of four Scorecard checks: Code-Review, Security-Policy, Branch-Protection, Token-Permissions | OpenSSF Scorecard | no, latest snapshot | lower |
| Vulnerability history | Earlier advisories for the package, aliases counted once | OSV | yes | more |
| Community votes | Net votes with explanations | vote form | no, collected later | higher |

A signal was included only if it is free and public for any PyPI package, measurable as of disclosure (or flagged when not), covers a distinct part of priority, and can be explained in one sentence. EPSS, the CISA KEV list, GitHub stars, exploit availability and LLM judgments were considered and left out of the score; LLM judgments because a model is not transparent or reproducible the way a formula is.

**Two views.** Dependents, Scorecard and votes cannot be measured as of disclosure, so they carry hindsight. The **primary view**, which gives the headline result, uses only the five measures taken exactly as of disclosure: CVSS, downloads, commits, days since release and earlier advisories. The **full view** adds the other three and is reported separately.

### 4.3 Scoring and weights

Each measure is ranked across the cases being scored, with ties sharing the average rank, rescaled to 0–1 (1 = most urgent) and flipped where a lower value raises priority. Ranks keep heavy-tailed counts such as downloads, which span six orders of magnitude, from swamping the other signals, and put points, days and counts on one scale. The proposal's log scaling with min–max rescaling was kept as a candidate.

The score is a weighted mean of the normalized measures. Weights are set per signal group and split equally within a group. A missing measure's weight is shared among the case's other measures.

Following the proposal, six candidate settings fixed before any rating existed were scored on the 14 development cases, and the best was frozen under the git tag `weights-frozen`. The code refuses to load held-out ratings unless that tag exists and the weights match it. The frozen setting is **severity 3, every other group 1**. In the primary view, security practices and votes have no measure and drop out, so the effective shares are CVSS 50%, downloads 17%, earlier advisories 17%, commits 8% and days since release 8%.

*Example.* C018, an authlib flaw that lets anyone holding the public key forge login tokens, scores 0.487: CVSS 7.4 (16th of 26 held-out cases) contributes 0.200, high downloads 0.133, commits 0.070, release age 0.047 and earlier advisories 0.037. That places it 16th of 26. The reviewers placed it 2nd, because the flaw works under default use of the library, which none of the five measures captures.

### 4.4 Ranked feed and demo

`fim feed` writes a static ranked page: every case with its score, each signal's contribution and a flag on any missing or snapshot value. This is the proposal's minimal ranked feed. `fim demo` opens a local page where anyone can paste advisory IDs, `package==version` pins or repository links. It measures each signal today, places each value on a percentile scale built from the 40 study cases, and shows the ranking several ways side by side, with the range of positions a case could take when a signal is missing. A second page ranks raw GitHub issues that have no advisory yet. Neither page has been evaluated against reviewers.

### 4.5 LLM evidence summaries (the proposal's optional extension)

As proposed, an open-weight model (gpt-oss-120b) summarizes each ranked case's evidence for a maintainer, and every summary is checked against its sources. The model lists every factual claim with its source, a verbatim quote from the advisory or one of our signal values. Code, not another model, checks that each quote appears in the advisory, each value matches the data, and every number in the summary appears in the evidence. Of 287 claims in 32 summaries, 285 checked out and 30 summaries were fully verified; the two failures were quotes that did not appear word for word in the advisory. The remaining 8 cases were held back by the provider's daily token limit. The summaries are shown in the feed and never change the ranking.

## 5. Evaluation

### 5.1 Dataset

From every PyPI advisory in OSV with a CVSS vector, a fixed version and a GitHub repository, disclosed between 2018 and mid-2025, we kept 2,532 candidates across about 700 projects. We dropped advisories whose disclosure date had been backfilled years later, packages with no PyPI release before the disclosure, and repositories without Scorecard data. A seeded draw (seed 329) gave a pool of 80, at most two per project. A random draw can make any ranking look good, so we kept the 12 cases whose severity disagreed most with the other signals plus 28 random ones. Whole projects were assigned to development or held-out, so no project's signals appear on both sides. The team reviewed every case and replaced 10.

| | Development | Held-out | Total |
| --- | --- | --- | --- |
| Cases | 14 | 26 | 40 |
| Projects | 12 | 21 | 33 |

The cases were disclosed between 2018 and 2025, mostly 2022–2024. CVSS ranges from 2.3 to 9.8 (median 7.4).

### 5.2 Ground truth

Two outside reviewers (R1 and R2) with security or open-source experience, neither of whom built the prototype, rated every case independently and without search engines or AI assistants. Each got an offline packet with the cases in random order under neutral codes, showing the package and its description, the advisory text, the weakness type, affected and fixed versions, the disclosure date and a link to the fix. The packet removed every value our score uses or that gives away the severity: CVSS scores and labels, advisory IDs, downloads, commits, Scorecard results and our ranks.

If reviewers rated cases from the same numbers our score uses, the score would agree with them by construction. So the headline question is a decision, not a measurement: *how urgently should a team that depends on this package fix this vulnerability?* Reviewers also rated Impact, Exploitability and Exposure (whether the vulnerable feature is commonly used and on by default) for the error analysis. A five-case pilot led to three clarifications before the rubric was frozen on November 17, 2026. The full rubric is in Appendix A.

A case's relevance is the mean of the two Priority ratings (1–5). Agreement was substantial: quadratic-weighted kappa 0.79 on development cases and 0.73 on held-out cases, with no gap of two points or more.

### 5.3 Comparisons and metrics

| | Plan, as proposed | As run |
| --- | --- | --- |
| Baselines | CVSS alone, reach alone, community votes alone | Same, plus a random order as the floor; votes not collected (Section 8) |
| Ablations | Remove each signal group in turn | Same |
| Primary metric | nDCG@10 | nDCG@10 with linear gain (relevance − 1) [16] |
| Secondary metrics | High-priority cases in the top 10; reviewer agreement | Same; the top-10 count turned out uninformative (Section 6.1) |
| Uncertainty | Bootstrap intervals | Paired bootstrap over cases, 2,000 resamples |
| Robustness | — | Rank stability with every weight perturbed by ±25%, 1,000 times |

## 6. Results

### 6.1 Held-out comparison

Primary view, 26 held-out cases, the pre-registered metric:

| Ranking | nDCG@10 | Combined minus this [95% CI] |
| --- | --- | --- |
| **Combined score** | **0.747** | |
| CVSS alone | 0.785 | −0.03 [−0.12, +0.04] |
| Downloads alone (reach) | 0.614 | +0.15 [−0.08, +0.40] |
| Combined without severity | 0.590 | +0.16 [−0.10, +0.39] |
| Combined without reach | 0.845 | −0.06 [−0.14, +0.03] |
| Combined without maintainer activity | 0.835 | −0.04 [−0.14, +0.09] |
| Combined without vulnerability history | 0.715 | +0.02 [−0.09, +0.12] |
| Random order | 0.678 | |

- **The combination did not beat CVSS alone.** Neither is clearly better. CVSS gives many cases the same score; averaged over every order of the tied cases it scores 0.775, with the same conclusion.
- **Reach points the wrong way.** Downloads alone fell below random, and removing reach gave the best of the pre-registered rankings. The same direction appeared on the development cases, where CVSS alone also beat the chosen setting (0.915 against 0.778).
- **The full view** (adding dependents and Scorecard) scored 0.761 against CVSS's 0.785.
- **The ranking is stable:** 8 of the top 10 cases stayed there in nearly every perturbed run. The weak result comes from what the signals measure, not from the exact weights.
- **The top-10 count was uninformative:** only 2 held-out cases had relevance of 4 or more, so every ranking scored 1.

### 6.2 Checks requested in the proposal feedback

- **Maintainer activity.** Varying only its weight from 0 to 3, in both directions, the held-out score is best at weight 0 (0.835). The data do not support "less active means more urgent". This does not contradict Zimmermann et al. [12], who measured how long unmaintained packages stay exposed across an ecosystem, not how urgent one bug is for one team.
- **Project size.** Relative to the reviewers, the combined score ranks the smaller half of projects about a fifth of the list lower than the larger half (+0.19 [−0.04, +0.41]); CVSS alone shows almost no such gap (+0.03). The reviewers rated the smaller half slightly *more* urgent.
- **Missing data.** No study case has a missing value, so we used an advisory from the demo with no CVSS score (a certifi root-certificate removal). With the weight redistributed it would rank 1st of the 40 study cases, but with its CVSS at either extreme anywhere from 1st to 29th. The demo now shows this range whenever a signal is missing.
- **Better weights?** Over 2,851 weightings of the five measures, the one tuned on development cases scored 0.744 on held-out cases, the same as the frozen weights. Tuning on half the cases and testing on the other half trailed CVSS by 0.07 on average.

### 6.3 Where the score and the reviewers disagree

| | Case | Our rank | Reviewers' rank | CVSS | What the reviewers' notes say |
| --- | --- | --- | --- | --- | --- |
| Too high | poetry | 4 | 19 | 9.8 | Code execution, but Windows-only and needs a planted file |
| Too high | sentry-sdk | 10 | 23.5 | 7.6 | Needs a non-default combination of settings |
| Too high | pillow | 10 | 23.5 | 7.5 | Needs attacker-controlled color strings, which few apps accept |
| Too low | authlib | 16 | 2 | 7.4 | Token forgery under default use |
| Too low | dbt-core | 24 | 5 | 3.2 | Access tokens written into a file teams commit |
| Too low | ceilometer | 26 | 12.5 | 4.0 | Service credentials logged at default verbosity |

Every over-ranked case scored high on CVSS, which assumes the worst case, but needed a non-default setup or unusual input. The under-ranked cases worked under default use, and three of the four leak secrets or forge identity. CVSS correlates with the reviewers' Exposure ratings at only +0.06 and +0.23. Downloads lifted popular packages and pushed down small infrastructure projects, although the rubric asks how urgent a fix is for a team that already uses the package, a question popularity does not answer.

Adding bug-level structured measures (the CVSS exploitability sub-score, EPSS, a consequence tier for the weakness type) narrowed the gap only slightly (best combination 0.836 on held-out cases, interval including zero). No structured field records whether the vulnerable code is on by default.

### 6.4 Follow-up: an LLM reading the advisory (post-hoc)

Because the missing information is in the text, we gave an LLM the same blinded card the reviewers saw and the same rubric, and fixed the rankings in code before the first call. The main model is the open-weight **gpt-oss-120b**, so anyone can rerun the result, at high reasoning effort with five runs per case. A first run at medium effort and the closed **Claude Opus 5.5** are shown for comparison. This experiment was designed after the held-out results were seen.

| Held-out 26, nDCG@10 (ties averaged) | gpt-oss-120b, high effort | gpt-oss-120b, medium effort | Claude Opus 5.5 |
| --- | --- | --- | --- |
| CVSS alone | 0.775 | 0.775 | 0.775 |
| Our score (frozen) | 0.747 | 0.747 | 0.747 |
| LLM Priority alone | **0.907** (+0.13 [+0.01, +0.25]) | 0.879 (+0.10 [−0.03, +0.26]) | **0.956** (+0.18 [+0.04, +0.32]) |
| Our score + LLM Exposure (fixed in advance) | 0.890 (+0.11 [+0.003, +0.23]) | 0.760 (−0.02 [−0.11, +0.11]) | 0.883 (+0.11 [+0.01, +0.20]) |
| Our score + LLM Priority + LLM Exposure | **0.932** (+0.16 [+0.03, +0.24]) | 0.863 (+0.09 [−0.04, +0.20]) | **0.950** (+0.17 [+0.06, +0.27]) |

Splitting the last row's gain over a random order into exact Shapley shares, the LLM ratings account for 88% of it with gpt-oss (87% with Claude), CVSS for about a quarter, and our package signals for −13%: they make it slightly worse.

This result has three limits. On all 40 cases, the open-weight rankings are only slightly ahead of CVSS and every interval includes zero (LLM alone 0.847 against 0.757); Claude stays ahead (0.930). The models may remember these public cases: gpt-oss at high effort said it recognized 26 of the 40, and on the other 14 it barely beats CVSS. And "LLM Priority" answers the same question that defines relevance, so it behaves more like a third reviewer than like a signal on equal terms with CVSS. Before running anything else we also committed to two more open-weight models, DeepSeek-V4-Pro and GLM-5.3; they have not been run, because the hosting account had no credit.

## 7. Discussion

**The hypothesis was not supported.** With public, structured signals, the combined score did not rank vulnerabilities better than CVSS alone, and the analysis shows why. Our score answers "which vulnerabilities affect the most people, in the projects that look least healthy?" The reviewers answered "how urgent is this bug for a team that uses the package?" On that question severity carries most of the signal, package-level signals add nothing, and popularity hurts.

**Who the package signals are for.** Every issue in one package shares the same downloads, commits, release age and history, so for a maintainer choosing among their own project's bugs those signals cannot separate the issues at all; only bug-level information can. Package signals can matter only when ranking across packages, and even there, popularity did not track the urgency our reviewers judged.

**What was missing is in the text.** The deciding information, whether the vulnerable code path is active by default, is written in the advisory and recorded in no structured field. An LLM reading the advisory recovers much of it, which is the strongest lead this project produced, but it needs fresh cases to confirm.

**Against the proposal's success criteria:** the prototype works end to end and reproduces every number from one command per step; every feature has a written definition, source, as-of rule and direction; and the comparison with the simpler baselines was run as planned and reported as a null result.

## 8. Deviations from the proposal

| Proposal | What happened | Why |
| --- | --- | --- |
| Weights frozen at the October 27 checkpoint | Frozen November 26 | Human rating was the critical path, as the plan expected; the rubric was frozen November 17 and the ratings came back the next week |
| Reviewers rate impact, breadth of exposure and urgency | One holistic Priority rating defines relevance; Impact, Exploitability and Exposure support the error analysis | A breadth rating based on popularity would agree with our reach signal by construction |
| Community votes as a signal and a baseline | Not collected | Recruiting voters for 40 cases did not fit beside two six-hour rating sessions. GitHub reactions on the fix discussions were too sparse to stand in (4 of 40 cases had any) |
| Log scaling with min–max rescaling | Rank normalization by default; min–max kept as a candidate | Prof. Goju's feedback and the heavy-tailed counts |
| 40–60 cases | 40 | Rating time: 40 cases took each reviewer about six hours |
| An optional LLM summary layer | Built as planned (Section 4.5); an LLM rating was also tested as a signal (Section 6.4) | The held-out result showed the missing information is in the advisory text |

## 9. Limitations

- **Small sample.** 26 held-out cases give intervals of about ±0.1 on nDCG@10, so most comparisons are inconclusive either way.
- **Compressed ratings.** Only two held-out cases were rated 4 or more, so those two carry most of nDCG@10.
- **Two reviewers, one framing.** Both answered from the point of view of a team that uses the package, which makes popularity irrelevant by design. A question about the Python ecosystem as a whole might reward reach.
- **Advisory text is today's version.** Most advisories were edited after disclosure, so reviewers and models may have read details not public at disclosure.
- **Sample bias.** Requiring Scorecard data leaned the sample toward larger projects. Dependents and Scorecard are current snapshots, used only in the full view.
- **The LLM results are post-hoc,** may be inflated by memorization, and depend on the model and its settings.
- **Python only.** Results may not hold for other ecosystems.

## 10. Future work

1. **Confirm the LLM result on fresh cases** disclosed after the models' training data, with the rankings frozen first.
2. **Make exposure a structured field.** A field such as "default configuration affected: yes / no / unknown" in the OSV schema would let any tool use the single most useful piece of information we found.
3. **Evaluate raw-issue triage**, the proposal's motivating scenario, on real security reports from project trackers before any advisory exists.
4. **Collect community votes** and ask a population-level rubric question, to test votes and reach on what they measure.
5. **More reviewers and more severe, default-on cases**, so the top of the ranking is better spread.
6. **Repeat the study on another ecosystem**, such as npm, to see whether the popularity effect is specific to Python.

## 11. Team and use of AI tools

| Member | Role |
| --- | --- |
| Adam Royal Johnson | Research and cases; evaluation |
| Christina Farhat | Research and cases; evaluation |
| Uzma Hamid | Prototype lead (pipeline, scoring, demo, reproducibility); research and evaluation |

As stated in the proposal, AI coding assistants wrote most of the code and the team reviewed it. The human work was choosing the cases, recruiting and coordinating the reviewers, setting the protocol and interpreting the results. The reviewers rated without AI assistance; the LLM ratings in Section 6.4 are an experiment, not ground truth.

## References

1. Anthropic. "Project Glasswing: An initial update." May 22, 2026. https://www.anthropic.com/research/glasswing-initial-update
2. The Register. "Open source maintainers are drowning in junk bug reports written by AI." December 10, 2024.
3. S. J. Vaughan-Nichols. "FFmpeg to Google: Fund Us or Stop Sending Bugs." The New Stack, November 11, 2025.
4. Google. OSV: Open Source Vulnerabilities. https://osv.dev/
5. GitHub. GitHub Advisory Database. https://github.com/advisories
6. Open Source Security Foundation. Criticality Score. https://github.com/ossf/criticality_score
7. Open Source Security Foundation. OpenSSF Scorecard. https://github.com/ossf/scorecard
8. J. Gottschlich et al. "The Three Pillars of Machine Programming." MAPL, 2018.
9. FIRST. Common Vulnerability Scoring System v3.1: Specification Document.
10. J. Jacobs et al. "Exploit Prediction Scoring System (EPSS)." Digital Threats: Research and Practice, 2021.
11. CISA. Stakeholder-Specific Vulnerability Categorization (SSVC). https://cisa.gov/ssvc
12. M. Zimmermann, C.-A. Staicu, C. Tenny and M. Pradel. "Small World with High Risks: A Study of Security Threats in the npm Ecosystem." USENIX Security, 2019.
13. H. Quan et al. "An Empirical Study of Vulnerabilities in Python Packages and Their Detection." MSR, 2026.
14. Python Software Foundation. PyPI BigQuery datasets. https://docs.pypi.org/api/bigquery/
15. Open Source Insights. https://deps.dev
16. K. Järvelin and J. Kekäläinen. "Cumulated Gain-Based Evaluation of IR Techniques." ACM TOIS, 2002.

## Appendix A: Reviewer rubric

Frozen November 17, 2026; the packet shows the same text (`tools/packets/rubric.yaml`). Each question uses a 1–5 scale unless noted.

**Q1. Priority** (defines relevance). *You maintain a large Python codebase that depends on this package. Your team has time for only a few security fixes this week. How urgently should this vulnerability be addressed? If the package is a tool, such as a compiler, picture the projects built with it. Weigh how bad it would be (Impact) against how likely your project is to be affected (Exposure).*
5 drop everything, fix today · 4 fix this week, ahead of most other work · 3 schedule within the normal release cycle · 2 fix eventually · 1 little practical risk.

**Q2. Impact.** *If exploited, how bad is the direct outcome?*
5 remote code execution or full compromise · 4 significant data exposure, authentication bypass or privilege escalation · 3 limited data exposure, integrity loss or meaningful denial of service · 2 minor information leak, or denial of service needing unusual conditions · 1 negligible.

**Q3. Exploitability.** *How easy is it for an attacker to trigger?*
5 remote, unauthenticated, trivial · 4 remote, with low privileges or a common precondition · 3 needs user interaction, specific input or moderate skill · 2 needs local access, high privileges or an unusual configuration · 1 theoretical.

**Q4. Exposure.** *Among projects that use this package, how likely are they to have the vulnerable code path active?*
5 core feature, on by default · 4 commonly used, or on by default in common setups · 3 a moderately common optional feature · 2 a rarely used feature or non-default configuration · 1 an obscure or deprecated path.

**Q5. Confidence** (1–3) and **Q6. Notes**, one or two sentences on what drove the Priority rating, required for every case.

## Appendix B: Reproducing the results

Setup is in the [README](../README.md). The headline comes from `fim tune` (development cases), then `fim evaluate --split heldout` and `fim stability --split heldout`. The checks in Section 6.2 come from `python -m tools.analysis.feedback` and `python -m tools.analysis.weights`, the disagreement analysis from `python -m tools.analysis.disagreements`, the LLM follow-up from `python -m tools.analysis.llm` (then `llm_combos` and `attribution`), and the evidence summaries from `python -m tools.summaries.build`. [RESULTS.md](RESULTS.md) lists every output file.
