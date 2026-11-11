# Reviewer Rubric (Proposed)

## Why the rubric looks like this

Our ground truth is expert judgment. If reviewers rate cases using the same numbers our score uses, such as CVSS, download counts or Scorecard results, the model will agree with them by construction. That would show agreement with a formula, not better prioritization. The rubric is built to avoid this:

1. **Reviewers do not see any of our signal values.** That includes the CVSS score and severity label, downloads, dependents, stars, Scorecard results, votes and our ranking.
2. **The headline question is a decision, not a measurement**: how urgently should this be fixed? Reviewers answer as experienced maintainers would, from the technical content of the advisory.
3. **Supporting dimensions are about the bug, not the package's statistics.** "Exposure" asks how commonly the vulnerable feature is used and whether it is on by default. It does not ask how many people download the package.

Reviewers will still recognize famous packages like `redis` or `aiohttp`, and that is legitimate expert knowledge. They are asked not to look anything up beyond the packet.

## Who rates

- Two independent reviewers per case, with some security or open-source maintenance experience, such as classmates, TAs or open-source contributors.
- Reviewers work independently and do not discuss cases until all ratings are submitted.

## What reviewers see (the evidence packet)

| Included | Excluded |
| --- | --- |
| Package name and its one-line PyPI description | CVSS score, vector and severity label (HIGH, CRITICAL) |
| Advisory title and full description | Downloads, dependents, GitHub stars |
| Weakness type (CWE name) | OpenSSF Scorecard results |
| Affected and fixed versions | Commit counts, release dates, earlier advisories |
| Disclosure date | Community votes and explanations |
| Link to the fix commit or pull request | Our scores, ranks and stability flags |

Case order is randomized separately for each reviewer.

## Questions per case

Each question uses a 1–5 scale. Reviewers should use the full scale: across the 40 cases, every level should appear at least once.

### Q1. Priority (headline grade, used for nDCG)

> *You maintain a large Python codebase that depends on this package. Your team has time for only a few security fixes this week. How urgently should this vulnerability be addressed?*

| Score | Anchor |
| --- | --- |
| 5 | Drop everything: fix or mitigate today |
| 4 | Fix this week, ahead of most other work |
| 3 | Schedule within the normal release cycle (weeks) |
| 2 | Fix eventually, when convenient |
| 1 | Little practical risk; could reasonably be accepted |

### Q2. Impact

> *If exploited, how bad is the outcome?*

| Score | Anchor |
| --- | --- |
| 5 | Remote code execution or full system or data compromise |
| 4 | Significant data exposure, authentication bypass or privilege escalation |
| 3 | Limited data exposure or integrity loss, or a meaningful denial of service |
| 2 | Minor information leak, or denial of service needing unusual conditions |
| 1 | Negligible security consequence |

### Q3. Exploitability

> *How easy is it for an attacker to trigger?*

| Score | Anchor |
| --- | --- |
| 5 | Remote and unauthenticated, with no user interaction and a trivial trigger |
| 4 | Remote, but needs low privileges or a common precondition |
| 3 | Needs user interaction, specific input or moderate skill |
| 2 | Needs local access, high privileges or an unusual configuration |
| 1 | Theoretical, or very hard to exploit in practice |

### Q4. Exposure

> *Among projects that use this package, how likely are they to have the vulnerable code path active?*

| Score | Anchor |
| --- | --- |
| 5 | Affects the core feature, on by default; nearly every user is exposed |
| 4 | Commonly used feature, or on by default in common setups |
| 3 | A moderately common, optional feature |
| 2 | A rarely used feature or a non-default configuration |
| 1 | Only an obscure or deprecated code path |

### Q5. Confidence (1–3)

How confident are you in the ratings above, given the packet? 3 = confident, 2 = somewhat, 1 = guessing. Cases with low confidence from both reviewers are reported separately, and their packets are improved after the pilot.

### Q6. Notes (free text, one or two sentences)

What drove your Priority rating? These notes are the raw material for the disagreement analysis.

## How ratings become ground truth

- **Relevance grade** = mean of the two reviewers' **Priority** scores, on a 1–5 scale.
- **High priority** = relevance ≥ 4. This is used for the "high-priority cases in the top 10" metric.
- **Agreement** = quadratic weighted Cohen's kappa on Priority.
- Impact, Exploitability and Exposure are not combined into the grade. They support the error analysis, for example "our model ranked this low because CVSS was low, but reviewers rated exploitability 5".
- Disagreements are not averaged away silently. Cases where reviewers differ by 2 or more points are listed in the report.

## File format

One row per reviewer per case in `data/labels/ratings.csv` (development cases) or `data/labels/sealed/ratings.csv` (held-out cases):

```
case_id,reviewer,priority,impact,exploitability,exposure,confidence,notes
C001,R1,4,5,3,4,2,"RCE but needs a crafted model file"
```

The code uses `priority` as the grade when the column is present ([fim/labels.py](../fim/labels.py)).

Reviewers never write this file by hand. They rate in their packet, which downloads a sheet keyed by neutral case codes, and `python -m tools.packets.collect` maps the codes back and files each row by split. See [tools/packets/README.md](../tools/packets/README.md). The questions and anchors shown in the packet live in [tools/packets/rubric.yaml](../tools/packets/rubric.yaml); change both files together.

## Time budget

About 8–10 minutes per case: roughly 6 hours per reviewer for 40 cases. Split it into two or three sessions so later cases are not rushed.

## Optional: pairwise decisions

If time allows, after the ratings each reviewer answers about 10 pairs drawn from the conflict cases (see `stratum` in the case list):

> *You can investigate only one of these two today. Which one, and why?*

These are reported as supplementary evidence: how often each ranking picks the same case as the reviewer. They do not replace the ratings or nDCG@10.

## Pilot checklist (5 development cases)

- [ ] Both reviewers rate the same 5 development cases.
- [ ] Compare Priority scores. Any gap of 2 or more points: discuss what the anchors failed to pin down, then reword them.
- [ ] Check that the packets were enough: no case should get confidence 1 from both reviewers.
- [ ] Freeze the rubric text and record the date here before full rating starts.
- [ ] Throw away the pilot ratings and re-rate those 5 cases with the final rubric.
