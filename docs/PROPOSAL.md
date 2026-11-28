# Project Proposal

> This is the project proposal as submitted on October 6, 2026, with two later updates from Prof. Goju's feedback: signals are named as nouns, and measures are rank-ordered. For what we built and found, see the [report](REPORT.md) and the [results](RESULTS.md); Section 13 of the report lists where the project departed from this plan.

**From Identification to Mitigation: Combining Signals to Prioritize Security Issues in Open-Source Python Packages**

> **In one sentence:** AI tools now find more vulnerabilities than maintainers can fix, so we build a transparent scoring system that combines several public signals (severity, reach, maintainer activity, security practices, history and community votes) to decide *which issues to fix first*. We then test whether this combination ranks issues better than any single signal.

---

## Table of Contents

- [Quickstart](#quickstart)
- [The Problem](#the-problem)
- [Our Hypothesis](#our-hypothesis)
- [Approach at a Glance](#approach-at-a-glance)
- [System Design](#system-design)
- [Evaluation](#evaluation)
- [Related Work](#related-work)
- [Team](#team)
- [Timeline](#timeline)
- [References](#references)

---

## Quickstart

Setup and commands are in the [README](../README.md#quick-start).

---

## The Problem

AI systems now find security issues in open-source code at a volume maintainers cannot absorb. Choosing which issues to fix first has become the first step from **identification** to **mitigation**.

- By May 2026, Claude Mythos Preview had flagged **23,019 candidate vulnerabilities** across more than **1,000 open-source projects** [1].
- Anthropic names human capacity to triage, report and patch as the bottleneck, and much of that work falls on volunteer maintainers [1–3].
- The information needed to prioritize these issues is **scattered**. Severity lives in advisories, usage in package registries and maintainer activity in repositories [4–7].

## Our Hypothesis

> **Combining these signals ranks security issues better than any single signal alone.**

If one signal turns out to work as well as the combination, that is also a useful finding.

This project automates **security triage**, the decision that comes before any fix. That places it in the *adaptation* pillar of machine programming, which concerns using machine learning to change existing software [8]. Its technical focus is the shift from *identifying* vulnerabilities to *qualifying and prioritizing* them.

## Approach at a Glance

```
 OSV / GHSA      PyPI / deps.dev     GitHub      OpenSSF Scorecard     Community votes
      │                │                │                │                     │
      └────────────────┴───────┬────────┴────────────────┴─────────────────────┘
                               ▼
                 Feature extraction (as of disclosure date)
                               ▼
                 Normalize to 0–1 (log scale, inversions)
                               ▼
                 Transparent weighted score
                               ▼
                 Ranked feed  ──►  Compare against single-signal baselines
```

1. **Collect** 40–60 historical Python vulnerabilities from OSV and PyVul [4, 13].
2. **Extract** a small set of signals for each issue from OSV, GitHub, PyPI and OpenSSF.
3. **Normalize and combine** them in a transparent weighted score.
4. **Tune** the weights on development cases, then **freeze** them.
5. **Compare** the held-out ranking against CVSS alone, project reach alone and community voting alone.
6. *(Optional)* Use an LLM to **summarize** the evidence behind each ranked issue.

**Success means** a working prototype, explicit feature definitions and a clear comparison with simpler baselines.

## System Design

The prototype pulls a small set of signals for each issue, normalizes them, combines them in a transparent score and shows the result in a minimal ranked feed.

### Inputs

Each item is **one vulnerability in one PyPI package**, with its advisory, affected versions and disclosure date. Unverified concerns can be added under a clear label but are kept out of the evaluation.

### Features

Each feature is measured **as of the disclosure date** wherever historical data exists. Signals are named as nouns. Their effect on priority is listed separately in the last column, so the measurement and the assumption about it stay distinct. [Section 5 of the report](REPORT.md#5-signals) explains how the six signals were chosen.

| Signal | What we measure | Source | Direction |
|---|---|---|---|
| **Severity** | CVSS base score in the advisory | OSV, GHSA [4, 5] | higher score raises priority |
| **Downloads / dependents** | PyPI downloads in the prior 30 days; number of dependent packages | PyPI statistics [14]; deps.dev [15] | higher count raises priority |
| **Maintainer activity** | Commits in the prior 90 days; days since last release | GitHub; PyPI | fewer commits and older releases raise priority |
| **Security practices** | Mean of Scorecard checks Code-Review, Security-Policy, Branch-Protection, Token-Permissions | OpenSSF Scorecard [7] | lower score raises priority |
| **Vulnerability history** | Earlier advisories for the same package | OSV [4] | more advisories raise priority |
| **Community votes** | Net votes, each with a short explanation | Vote form | higher net votes raise priority |

**Why lower activity raises priority:** unmaintained packages stay exposed for years [12]. The reviewers' rubric defines priority the same way.

### Scoring

- Each measure's values are **rank-ordered** across cases and rescaled to **0–1**, then inverted where lower values raise priority. Ranks keep heavy-tailed counts like downloads from dominating. The proposal's log scale with min-max rescaling is kept as an alternative, chosen on development cases only.
- The score is a **weighted sum** of the normalized measures, which makes it a weighted rank aggregation.
- Missing values are **flagged** on the ranked item.

### Weights

We try a few weight settings on the development cases, keep the one that best matches the reviewers' judgments and **freeze it before** evaluating the held-out cases.

### Community Layer

Participants vote, add a short explanation and see a ranked feed with each item's evidence. It is **not** a full Reddit-style platform, and it lists only **historical, already-fixed** cases.

### Optional: LLM Evidence Summaries

If time permits, an open-weight model summarizes each item's evidence, and we check each summary against its sources.

## Evaluation

The core experiment compares the **combined score** with **three single-signal baselines** on held-out cases.

| Aspect | Plan |
|---|---|
| **Dataset** | 40–60 historical Python vulnerabilities across 20–30 projects, from OSV and PyVul [4, 13]. About ⅓ are development cases and the rest are held out. The two sets come from **different projects**. |
| **Baselines** | CVSS alone · project reach alone · community voting alone |
| **Ablations** | Remove each signal group in turn to measure what it adds |
| **Ground truth** | Two reviewers who do not see the rankings or votes rate each case's *impact*, *breadth of exposure* and *urgency* using a shared rubric. Disagreements and uncertain evidence are recorded. |
| **Metrics** | **nDCG@10** (are important issues near the top?), count of high-priority issues in the top 10 and inter-reviewer agreement |

**Limitations:** votes on past cases carry hindsight, the sample is small and results may not generalize beyond Python.

## Related Work

Existing tools each score one part of the problem. This project combines them and tests whether the combination ranks issues better.

| Area | Work | How we use it |
|---|---|---|
| Vulnerability records | OSV [4], GitHub Advisory Database [5] | Source of cases and severity data |
| Severity and prioritization | CVSS [9] | Main baseline |
| | EPSS [10] | Estimates likelihood of exploitation |
| | SSVC [11] | Turns several factors into a recommended action |
| Project signals | OpenSSF Criticality Score [6], OpenSSF Scorecard [7] | We reuse these kinds of signals but rank *individual issues*, not projects |
| Ecosystem research | Zimmermann et al. [12] | Single packages reach large parts of an ecosystem; unmaintained packages keep depending on vulnerable code for years |
| | PyVul [13] | Benchmark of 1,157 developer-verified Python vulnerabilities |

**How this project differs:** it combines vulnerability, ecosystem, repository and community signals for each issue, and tests the combination against each signal alone on held-out cases.

## Team

Each member spends 5–10 hours per week. Each workstream has a lead, and the team shares the analysis and writing.

| Member | Stanford email | Units |
|---|---|---|
| Adam Royal Johnson | adam98@stanford.edu | 4 |
| Christina Farhat | cmfarhat@stanford.edu | 4 |
| Uzma Hamid | uzmah@stanford.edu | 3 |

| Role | Lead | Responsibilities |
|---|---|---|
| Research and cases | Adam / Christina / Uzma | Case selection, related work, evidence packets, pilot participants |
| Prototype | Uzma | Feature extraction, scoring function, feed, baselines, reproducibility |
| Evaluation | Adam / Christina / Uzma | Rubric, reviewer coordination, metrics, ablations, statistics |

AI coding assistants write most of the code, and the team reviews it. Team hours go mainly to case collection, evaluation and writing.

## Timeline

Weights are **frozen at the October 27 checkpoint**, and the held-out comparison runs in Weeks 5–7.

| Week | Focus | Owner |
|---|---|---|
| 1 (Oct 6) | Submit proposal by 5:59 pm PT. Confirm roles, features, rubric and data access. | All |
| 2 (Oct 13) | Collect advisories and signals. Build the feed and baselines. | Research lead; prototype lead |
| 3 (Oct 20) | Pilot the rubric on development cases, collect their votes and set the weights. | Prototype lead; evaluation lead |
| 4 (Oct 27) | **Checkpoint:** working demo, frozen weights, first comparisons and remaining risks. | All |
| 5 (Nov 3) | Reviewer ratings and votes for held-out cases. | Evaluation lead; research lead |
| 6 (Nov 10) | Compare the combined score with each baseline; remove each signal group in turn. | Evaluation lead; prototype lead |
| 7 (Nov 17) | Study disagreements and failures. Optional LLM summaries. | All |
| 8 (Nov 24) | Thanksgiving week (Nov 26): draft the report and slides. | All |
| 9 (Dec 1) | Submit the final report and present the prototype and findings. | All |

## References

1. Anthropic. "Project Glasswing: An initial update." May 22, 2026. https://www.anthropic.com/research/glasswing-initial-update
2. The Register. "Open source maintainers are drowning in junk bug reports written by AI." December 10, 2024. https://www.theregister.com/2024/12/10/ai_slop_bug_reports/
3. S. J. Vaughan-Nichols. "FFmpeg to Google: Fund Us or Stop Sending Bugs." The New Stack, November 11, 2025. https://thenewstack.io/ffmpeg-to-google-fund-us-or-stop-sending-bugs/
4. Google. OSV - Open Source Vulnerabilities. Database and API. https://osv.dev/ ; Google Open Source Blog. "Launching OSV - Better Vulnerability Triage for Open Source." 2021. https://opensource.googleblog.com/2021/02/launching-osv-better-vulnerability.html
5. GitHub. "GitHub Advisory Database." GitHub Docs. https://docs.github.com/en/code-security/concepts/vulnerability-reporting-and-management/github-advisory-database
6. Open Source Security Foundation. Criticality Score. Project and source repository. https://openssf.org/projects/criticality-score/ ; https://github.com/ossf/criticality_score
7. Open Source Security Foundation. OpenSSF Scorecard. Project and source repository. https://openssf.org/scorecard/ ; https://github.com/ossf/scorecard
8. J. Gottschlich, A. Solar-Lezama, N. Tatbul, M. Carbin, M. Rinard, R. Barzilay, S. Amarasinghe, J. B. Tenenbaum, and T. Mattson. "The Three Pillars of Machine Programming." MAPL, 2018. https://arxiv.org/abs/1803.07244
9. FIRST. Common Vulnerability Scoring System v3.1: Specification Document. https://www.first.org/cvss/v3.1/specification-document
10. J. Jacobs et al. "Exploit Prediction Scoring System (EPSS)." Digital Threats: Research and Practice, 2021. https://doi.org/10.1145/3436242
11. CISA. "Stakeholder-Specific Vulnerability Categorization (SSVC)." https://cisa.gov/ssvc
12. M. Zimmermann, C.-A. Staicu, C. Tenny, and M. Pradel. "Small World with High Risks: A Study of Security Threats in the npm Ecosystem." USENIX Security, 2019. https://www.usenix.org/conference/usenixsecurity19/presentation/zimmerman
13. H. Quan et al. "An Empirical Study of Vulnerabilities in Python Packages and Their Detection." MSR, 2026. https://arxiv.org/abs/2509.04260
14. Python Software Foundation. "BigQuery Datasets." PyPI Docs. https://docs.pypi.org/api/bigquery/
15. Open Source Insights (deps.dev). https://deps.dev
