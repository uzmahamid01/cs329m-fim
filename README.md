# FIM: Prioritizing Security Issues in Python Packages

**From Identification to Mitigation.** CS 329M, Stanford, Fall 2026. Adam Royal Johnson, Christina Farhat, Uzma Hamid.

Security tools now report vulnerabilities faster than maintainers can fix them, so someone has to decide what to fix first. This repository builds a transparent score that ranks vulnerabilities in PyPI packages from public signals (CVSS severity, downloads, maintainer activity and earlier advisories, each measured as of the disclosure date) and tests it against blind expert ratings on 40 historical cases.

**Result.** On the 26 held-out cases the combined score did not beat CVSS alone: nDCG@10 0.747 against 0.785, a difference of −0.03 [−0.12, +0.04]. Package popularity pointed the wrong way. What the experts weighed and CVSS misses is whether the vulnerable code path is on by default, which is written only in the advisory text. In post-hoc tests an LLM reading that text ranked the cases much closer to the experts; that result still needs fresh cases to confirm.

## Documents

| Document | What it is |
| --- | --- |
| [docs/REPORT.md](docs/REPORT.md) | The final report: background, method, signals, rubric, evaluation, results, decisions and trade-offs, limitations, future work |
| [docs/RESULTS.md](docs/RESULTS.md) | Every result table, with the command that regenerates it |
| [docs/PROPOSAL.md](docs/PROPOSAL.md) | The project proposal as submitted |

## Quick start

You need Python 3.10 or later and [uv](https://docs.astral.sh/uv/).

```bash
uv venv .venv && uv pip install -p .venv -e ".[dev]"
source .venv/bin/activate
pytest                      # 100 tests
```

Optional extras: `.[bigquery]` to collect download counts, `.[llm]` for the Claude comparison rater. The open-weight model needs no extra package.

**What is in git and what is not.** The case list, the feature table (`data/features.parquet`), the development ratings and every result CSV are committed, so the numbers in the report can be checked without rerunning anything. Three things are not committed:

- `data/raw/`: the cache of API responses, repository clones and LLM answers (about 1 GB). Scripts rebuild it on first run, which needs network access and, for the LLM raters, API keys.
- `data/labels/sealed/`: the held-out ratings, which `fim evaluate --split heldout` and the post-hoc analyses need.
- `data/packets/`: the reviewer packets and the key that maps their neutral codes to cases.

**Credentials, only for collecting data or calling models.** Put keys in the environment or in `fim/.env`, which is git-ignored:

| Variable | Needed for |
| --- | --- |
| `FIM_BQ_PROJECT` and `gcloud auth application-default login` | Download counts from the PyPI BigQuery dataset |
| `GITHUB_TOKEN` (or a logged-in `gh`) | Higher GitHub rate limits; the reactions analysis |
| `GROQ_API_KEY` | The open-weight LLM (gpt-oss-120b): ratings, evidence summaries and the demo's default LLM reader |
| `ANTHROPIC_API_KEY` | Claude, the closed comparison model, and the demo's optional Claude reader |
| `OPENROUTER_API_KEY` | Other open-weight models (the DeepSeek and GLM follow-ups) |

## Running the pipeline

```bash
# 1. Cases
fim candidates                              # every usable PyPI advisory in OSV -> data/candidates.csv
fim select --n 80 --out pool.csv            # seeded pool of 80, split by project
fim --cases data/pool.csv features          # signals for the pool
fim --cases data/pool.csv stratify          # 12 conflict + 28 representative -> data/cases.draft.csv
python -m tools.review.build                # team review page
python -m tools.review.apply                # team decisions -> data/cases.csv (frozen)

# 2. Signals and the ranked page
fim run                                     # features + feed/index.html
python -m tools.summaries.build             # optional: LLM evidence summaries, checked against the sources; shown by fim feed

# 3. Expert ratings
python -m tools.packets.build --reviewers R1 R2   # one blind offline packet per reviewer
python -m tools.packets.collect <sheets>          # dev ratings -> data/labels/, held-out -> data/labels/sealed/

# 4. Tune, freeze, test
fim tune                                    # choose weights on development cases
git commit configs/weights.yaml -m "Freeze weights" && git tag weights-frozen
fim evaluate --split heldout                # the headline comparison, both views
fim stability --split heldout               # how much the top 10 depends on the exact weights
```

The post-hoc analyses are listed in [tools/README.md](tools/README.md) and Appendix B of the report. Every `fim` command takes `--cases <file>` to run on another case list; `fim --help` lists them.

## Demo

```bash
fim demo                                    # opens http://127.0.0.1:8330
```

Paste advisory IDs (`GHSA-…`, `PYSEC-…`, `CVE-…`), `package==version` pins or GitHub repository links, one per line. A bare package name or repository is checked at its latest release. The page finds the matching advisories, measures every signal today and places each value on a percentile scale built from the 40 study cases. It orders the results four ways: **CVSS only**, **our score** (the frozen score the study tested), **LLM only** and **our score + LLM** (adding the LLM's exposure rating). The LLM reader is selectable: **gpt-oss-120b on Groq** (open-weight, `GROQ_API_KEY`), **Claude** (`ANTHROPIC_API_KEY` and the `.[llm]` extra) or none. Each model's ratings are compared with that same model's ratings of the 40 study cases. A panel shows how closely each order matched the reviewers on held-out cases, and each row shows what drove its position, its movement compared with CVSS, and a range of possible positions when a signal is missing. A link such as `http://127.0.0.1:8330/?q=GHSA-27mf-ghqm-j3j8%0Aauthlib==1.3.0&model=claude` opens pre-filled.

**Raw issues, no advisory needed:** `http://127.0.0.1:8330/issues`. Paste up to 10 GitHub issue or pull request links (or `owner/repo#123`). An open-weight model (gpt-oss-120b on Groq, or Claude) reads each report with the reviewers' rubric. The page ranks the issues against each other and shows where each would sit among the 40 study cases, scored with our signals plus the model's Priority and Exposure. A raw issue has no CVSS score, so the page also shows how far each position could move if it had one. Issues from one package share every package signal, so the model's reading is what separates them. This mode has not been evaluated against reviewers.

## Repository layout

```
configs/        weights.yaml (frozen), the six candidate settings, pipeline settings
fim/            the pipeline, run as `fim`
  cli.py          every command; start here to follow the flow
  signals.py      every signal and measure: name, source, direction, whether it is leakage-safe
  candidates.py   find advisories, draw the pool, pick conflict cases
  cases.py        load and check the case list (no project in both splits)
  collect/        one fetcher per source: OSV, PyPI, BigQuery downloads, deps.dev, git, Scorecard, EPSS
  http.py         caches every web response under data/raw/
  features.py     the feature table; stops on any value dated after disclosure
  score.py        rank normalization and the weighted score
  baselines.py    CVSS only, reach only, votes only, and one ablation per signal group
  labels.py       reads ratings; guard.py keeps held-out ratings locked until the weights are frozen
  evaluate.py     nDCG@10, kappa, paired bootstrap
  stability.py    rank stability under weight changes
  feed.py, demo/  the static ranked page and the live demo (advisories at /, raw GitHub issues at /issues)
tools/          one-off team steps (see tools/README.md)
  review/         the team's review of the draft case list
  packets/        blind reviewer packets, redaction, filing returned ratings
  summaries/      LLM evidence summaries for the feed, each claim checked against the advisory and signals
  analysis/       post-hoc analyses: disagreements, sensitivity, feedback checks, weight search,
                  bug-level variants, LLM raters, GitHub reactions
tests/          100 tests
data/           case lists, feature table, ratings, result CSVs (raw caches git-ignored)
docs/           the report, the results and the proposal
```

## Guardrails

Each rule that protects the held-out result is enforced in code:

- No measurement dated after disclosure (`fim/features.py`).
- No project in both the development and held-out sets (`fim/cases.py`).
- Held-out ratings cannot be read until `configs/weights.yaml` matches the `weights-frozen` git tag (`fim/guard.py`).
- Reviewers never see CVSS, advisory IDs or any signal (`tools/packets/redact.py`).
- Signals that carry hindsight stay out of the headline view (`fim/signals.py`).
