# Team Tools

These one-time human steps sit beside the `fim` pipeline: reviewing the case list and running the outside reviewers. They read the pipeline's data but are not part of the experiment. Run everything from the repo root as modules (`python -m tools.<tool>.<script>`).

```
tools/
  common/     shared: advisory, package and CWE lookups; Markdown renderer; page builder
  review/     the team's hand review of the draft case list   -> data/cases.csv
  packets/    blind rating packets for the outside reviewers   -> data/labels/
  analysis/   error analysis after the weights are frozen      -> data/disagreements_*.csv
```

| Step | Command | Details |
| --- | --- | --- |
| Team reviews the draft cases | `python -m tools.review.build`, then publish | [review/README.md](review/README.md) |
| Freeze the case list | `python -m tools.review.apply` | [review/README.md](review/README.md) |
| Pilot the rubric | `python -m tools.packets.build --reviewers R1 R2 --round pilot` | [packets/README.md](packets/README.md) |
| Full rating round | `python -m tools.packets.build --reviewers R1 R2` | [packets/README.md](packets/README.md) |
| File returned ratings | `python -m tools.packets.collect <sheets>` | [packets/README.md](packets/README.md) |
| Disagreement analysis | `python -m tools.analysis.disagreements [--split heldout] [--view primary]` | [../docs/RESULTS.md](../docs/RESULTS.md) |
| Exploratory version 2 (post-hoc) | `python -m tools.analysis.v2` | [../docs/RESULTS.md](../docs/RESULTS.md) |
| Exploratory LLM rater (post-hoc): open-weight gpt-oss-120b on Groq by default (`GROQ_API_KEY`), `--model claude-opus-5-5` for the closed comparison (`ANTHROPIC_API_KEY`) | `python -m tools.analysis.llm [--effort high --runs 5]` | [../docs/RESULTS.md](../docs/RESULTS.md) |
| Sensitivity: tied scores, drop-one-case | `python -m tools.analysis.sensitivity` | [../docs/RESULTS.md](../docs/RESULTS.md) |
| Feedback checks: worked example, missing data, maintenance sweep, project size | `python -m tools.analysis.feedback` | [../docs/RESULTS.md](../docs/RESULTS.md) |
| Weight search: tuned on dev, nested, overfit ceiling (post-hoc) | `python -m tools.analysis.weights [--llm]` | [../docs/RESULTS.md](../docs/RESULTS.md) |
| Full method with an LLM: our signals + LLM priority + exposure, both models (post-hoc) | `python -m tools.analysis.llm_combos` | [../docs/RESULTS.md](../docs/RESULTS.md) |
| GitHub reactions as a stand-in for community votes (post-hoc; needs a GitHub token) | `python -m tools.analysis.reactions` | [../docs/RESULTS.md](../docs/RESULTS.md) |
| Where the full method's gain comes from: Shapley shares of CVSS, our signals and the LLM (post-hoc) | `python -m tools.analysis.attribution` | [../docs/RESULTS.md](../docs/RESULTS.md) |
| LLM evidence summaries for the feed, each checked against its sources (the proposal's extension; open-weight model via `GROQ_API_KEY`) | `python -m tools.summaries.build [--model …]`, then `fim feed` | [../docs/REPORT.md](../docs/REPORT.md) |
