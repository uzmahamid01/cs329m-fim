# Case List Review

This folder holds everything for the team's hand review of the draft case list, before we freeze `data/cases.csv`. It is separate from the `fim` pipeline on purpose: it is a one-time team step, not part of the experiment.

| File | What it does |
| --- | --- |
| `page.html` | The review page template, shared on claude.ai (its Markdown renderer comes from `tools/common/`) |
| `build.py` | Bakes the draft cases, advisories, signals, automatic checks and replacement suggestions into `dist/index.html` |
| `apply.py` | Turns the team's decisions into `data/cases.csv` |
| `shared.py` | Rules both scripts use: at most 2 cases per project, no project in both splits, no same-day duplicates |
| `decisions.json` | The exported team decisions (created at the end; commit it as the record of the review) |

## For reviewers: how to use the page

1. Open the link and sign in to claude.ai. The top-right badge says **Live** when your verdicts are being saved.
2. Pick a case from the list on the left. Start with the **Needs my review** filter.
3. Read the advisory and the automatic checks, then choose **Keep**, **Replace** or **Drop** (keys `1`, `2`, `3`; `j`/`k` move between cases).
   - **Keep**: a real, clear vulnerability in this PyPI package that a reviewer could judge from the advisory text.
   - **Replace**: something is wrong with it (pick a reason). Choose one of the suggested replacements, which already respect the project and split rules.
   - **Drop**: remove without replacing. Use this rarely, since it shrinks the case list.
4. Add a short note when your verdict isn't obvious. Everyone sees everyone's verdicts and notes live.
5. When the team agrees on a case, anyone records the **Team decision** at the bottom of the Team card. **Disputed** filters to cases where verdicts differ.

What to check for each case:

- The advisory describes a vulnerability in **this** PyPI package. Watch for C/C++ libraries or server apps whose PyPI package is only bindings or a client; the "fixed version is not on PyPI" check catches most of these.
- The repository is the package's real source repo.
- The disclosure date and the fixed version look right.
- A reviewer could judge priority from the advisory text alone, without the CVSS score.
- It is not a near-duplicate of another case.

The signals table is for the team only. The reviewers who rate cases later never see CVSS, downloads or any other signal (see `docs/REPORT.md`, Section 7).

## For the maintainer: build, share, apply

```bash
cd "/Users/uzmahamid/fall'26_stanford/cs329m-fim"
export FIM_BQ_PROJECT=fim-pypi

# 1. Build the page from the current draft
.venv/bin/fim --cases data/cases.draft.csv features   # only if the draft changed
.venv/bin/python -m tools.review.build                 # -> tools/review/dist/index.html
```

2. Publish `tools/review/dist/index.html` as a claude.ai artifact; Claude does this from the session. Then share it with the team from the artifact's **Share** menu. Teammates need **Contributor** or **Editor** access to record verdicts; viewers can only browse.

3. When every case has a team decision, open the page's **Export** tab, copy the JSON into `tools/review/decisions.json` (or ask Claude to pull it from the page), then:

```bash
.venv/bin/python -m tools.review.apply --dry-run   # preview the changes
.venv/bin/python -m tools.review.apply             # writes data/cases.csv
.venv/bin/fim features                             # rebuild the feature table for the final list
```

`apply.py` refuses to run if a case has no decision, if a replacement breaks the case-list rules, or if reviewer ratings already exist. It won't overwrite an existing `data/cases.csv` without `--force`.

Rebuilding the page (step 1) after the draft changes keeps the verdicts already recorded. They are stored by case ID, so a case whose ID now points to a different advisory keeps its old verdicts. Clear those by hand.
