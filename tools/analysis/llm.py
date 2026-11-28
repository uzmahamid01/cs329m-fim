"""An LLM rates each case's blinded advisory with the reviewers' rubric; its rankings are compared with CVSS.

Run:
  python -m tools.analysis.llm [--effort high --runs 5]     gpt-oss-120b on Groq (default)
  python -m tools.analysis.llm --model claude-opus-5-5      Claude, the closed comparison
  add --cases C001 C002 to rate only those cases
Needs:  GROQ_API_KEY or ANTHROPIC_API_KEY, in the environment or fim/.env
Writes: data/llm_ratings*.csv, data/llm_results*.csv. Answers are cached under data/raw/llm/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Literal

import pandas as pd
import yaml
from pydantic import BaseModel

from fim import evaluate, features, guard, labels, paths
from tools.analysis import v2

MODEL = "claude-opus-5-5"  # Claude, the closed comparison model; its files keep the original names (no suffix)
OPEN_MODEL, OPEN_PROVIDER = "openai/gpt-oss-120b", "groq"  # the command-line default: open-weight
RUNS = 3
# provider -> (base URL, key variable, how it takes gpt-oss's reasoning effort, default tokens-per-minute pace)
# Groq's free tier allows 8,000 tokens per minute for gpt-oss-120b (x-ratelimit-limit-tokens, Nov 2026);
# pacing a little under it avoids 429s. Pass --tpm 0 on a paid tier to send as fast as --workers allows.
PROVIDERS = {
    "groq": ("https://api.groq.com/openai/v1", "GROQ_API_KEY", "reasoning_effort", 7000),
    "openrouter": ("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", "reasoning", 0),
    "together": ("https://api.together.xyz/v1", "TOGETHER_API_KEY", "reasoning_effort", 0),
}
EXPECTED_OUTPUT_TOKENS = 800  # reasoning + answer, from the C001 smoke test (537-637)


class TokenPace:
    """Keep the tokens sent in any 60-second window under a budget, across worker threads.
    Each request books an estimate up front; the estimate is replaced by the real usage afterwards."""

    def __init__(self, tpm: int):
        self.tpm, self.lock, self.log = tpm, threading.Lock(), deque()  # (time, tokens)

    def _used(self, now: float) -> int:
        while self.log and now - self.log[0][0] > 60:
            self.log.popleft()
        return sum(t for _, t in self.log)

    def book(self, estimate: int):
        if self.tpm <= 0:
            return None
        while True:
            with self.lock:
                now = time.monotonic()
                if self._used(now) + estimate <= self.tpm or not self.log:
                    entry = [now, estimate]
                    self.log.append(entry)
                    return entry
                wait = 60 - (now - self.log[0][0]) + 0.5
            time.sleep(max(wait, 0.5))

    def settle(self, entry, actual: int) -> None:
        if entry is not None and actual:
            with self.lock:
                entry[1] = actual
REASONING_EFFORT = "medium"  # matches Claude's default effort
K = v2.K
BOOT = v2.BOOT
PACKETS = Path(__file__).resolve().parents[1] / "packets"

# Fixed before any call was made.
RANKINGS = {
    "cvss_only": {"cvss": 1},
    "llm_only": {"llm_priority": 1},
    "cvss + llm_exposure": {"cvss": 1, "llm_exposure": 1},
    "ours + llm_exposure": {**v2.FROZEN, "llm_exposure": 3},
    "frozen (v1)": v2.FROZEN,
}

Grade = Literal[1, 2, 3, 4, 5]


class Rating(BaseModel):
    priority: Grade
    impact: Grade
    exploitability: Grade
    exposure: Grade
    confidence: Literal[1, 2, 3]
    recognized: bool
    notes: str


def questions() -> list[dict]:
    return yaml.safe_load((PACKETS / "rubric.yaml").read_text())["questions"]


def system_prompt() -> str:
    parts = [
        "You are one of several independent reviewers in a study of how maintainers triage security "
        "vulnerabilities in Python (PyPI) packages. For each case you get the advisory text and the "
        "package it affects. Advisory IDs, CVSS scores and severity statements have been removed on "
        "purpose: judge from the technical content, as a careful maintainer would.",
        "Answer each question on its scale. Use the whole scale where it fits; do not hedge to the middle.",
    ]
    for q in questions():
        scale = "\n".join(f"  {k}: {v}" for k, v in sorted(q["scale"].items(), reverse=True))
        parts.append(f"{q['title']} ({q['key']}): {q['prompt'].strip()}\n{scale}")
    parts.append("recognized: true if you recognize this specific vulnerability from outside this text "
                 "(for example, you remember its CVE or its real-world impact), else false.\n"
                 "notes: one or two sentences on what drove your Priority.")
    return "\n\n".join(parts)


def case_text(card: dict) -> str:
    lines = [f"Package: {card['package']}"]
    if card["description"]:
        lines.append(f"Package description: {card['description']}")
    lines += [f"Disclosed: {card['disclosed']}", f"Affected versions: {card['affected'] or 'not stated'}",
              f"Fixed in: {card['fixed'] or 'not stated'}"]
    if card["cwes"]:
        lines.append("Weakness types: " + "; ".join(f"{c['id']} {c['name']}".strip() for c in card["cwes"]))
    lines += ["", f"Title: {card['title']}", "", card["details"] or "(no details)"]
    if card["fixes"]:
        lines += ["", "Fix links: " + " ".join(card["fixes"])]
    return "\n".join(lines)


def load_key(name: str = "ANTHROPIC_API_KEY") -> str:
    if not os.environ.get(name):
        env = Path(__file__).resolve().parents[2] / "fim" / ".env"
        for line in env.read_text().splitlines() if env.exists() else []:
            k, _, v = line.partition("=")
            if k.strip() == name:
                os.environ[name] = v.strip().strip("'\"")
    if not os.environ.get(name):
        raise SystemExit(f"set {name} or put it in fim/.env")
    return os.environ[name]


def rating_schema() -> dict:
    """The Rating model as a strict JSON schema: every field required, nothing extra."""
    schema = Rating.model_json_schema()
    schema["additionalProperties"] = False
    schema["required"] = list(schema["properties"])
    return schema


def request_body(model: str, effort_param: str, effort: str, system: str, text: str, json_schema: bool = True) -> dict:
    """The /chat/completions request: temperature 0, the rubric as system prompt, a strict JSON schema."""
    body = {"model": model, "temperature": 0, "max_tokens": 8000,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": text}]}
    if json_schema:
        body["response_format"] = {"type": "json_schema",
                                   "json_schema": {"name": "rating", "strict": True, "schema": rating_schema()}}
    else:  # provider without schema support: ask for JSON and describe the fields
        body["response_format"] = {"type": "json_object"}
        body["messages"][0]["content"] += ("\n\nAnswer with one JSON object with exactly these fields: "
                                           + json.dumps(rating_schema()["properties"]))
    if effort_param == "reasoning":
        body["reasoning"] = {"effort": effort}
    else:
        body["reasoning_effort"] = effort
    return body


class OpenAICompatible:
    """An open-weight model behind a provider's OpenAI-compatible /chat/completions endpoint."""

    def __init__(self, model: str, provider: str, effort: str = REASONING_EFFORT, tpm: int | None = None):
        if provider not in PROVIDERS:
            raise SystemExit(f"--provider must be one of {sorted(PROVIDERS)}")
        import requests
        self.model, self.provider, self.effort = model, provider, effort
        self.base, key_name, self.effort_param, default_tpm = PROVIDERS[provider]
        self.pace = TokenPace(default_tpm if tpm is None else tpm)
        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"Bearer {load_key(key_name)}",
                                     "Content-Type": "application/json"})

    def body(self, system: str, text: str, json_schema: bool = True) -> dict:
        b = request_body(self.model, self.effort_param, self.effort, system, text, json_schema)
        if self.provider == "openrouter":  # route only to hosts that honour every parameter sent
            b["provider"] = {"require_parameters": True}
        return b

    def _post(self, body: dict):
        estimate = len(json.dumps(body["messages"])) // 3 + EXPECTED_OUTPUT_TOKENS
        deadline = time.monotonic() + 600  # keep retrying a rate limit for up to 10 minutes
        attempt = 0
        while True:
            entry = self.pace.book(estimate)
            r = self.session.post(f"{self.base}/chat/completions", json=body, timeout=180)
            if r.status_code == 200:
                usage = (r.json().get("usage") or {})
                self.pace.settle(entry, usage.get("total_tokens", 0))
            if r.status_code == 429 and re.search(r"per day|\bTPD\b|\bRPD\b", r.text):
                return r  # a daily cap: waiting minutes will not help, so fail now (the rerun resumes)
            if (r.status_code == 429 or r.status_code >= 500) and time.monotonic() < deadline:
                attempt += 1
                time.sleep(float(r.headers.get("retry-after") or 0) or min(60, 2 ** attempt))
                continue
            return r

    def complete(self, system: str, text: str) -> dict:
        out = {"model": self.model, "provider": self.provider, "stop_reason": None,
               "input_tokens": 0, "output_tokens": 0}
        json_schema = True
        for attempt in range(3):  # a malformed answer is retried, then recorded as missing
            r = self._post(self.body(system, text, json_schema))
            if r.status_code == 400 and json_schema and "response_format" in r.text:
                json_schema = False  # this provider does not take a JSON schema
                continue
            r.raise_for_status()
            data = r.json()
            choice = data["choices"][0]
            usage = data.get("usage") or {}
            out.update(stop_reason=choice.get("finish_reason"), served_by=data.get("provider"),
                       input_tokens=out["input_tokens"] + usage.get("prompt_tokens", 0),
                       output_tokens=out["output_tokens"] + usage.get("completion_tokens", 0))
            try:
                out.update(parse_rating(choice["message"].get("content") or "").model_dump())
                return out
            except ValueError:
                out["stop_reason"] = "invalid_json"
        return out


def parse_rating(content: str) -> "Rating":
    """Validate a model's JSON answer; tolerate a Markdown code fence around it."""
    m = re.search(r"\{.*\}", content, re.S)
    if not m:
        raise ValueError("no JSON object in the answer")
    return Rating.model_validate_json(m.group(0))  # raises pydantic.ValidationError (a ValueError)


def make_client(model: str = MODEL, provider: str | None = None, tpm: int | None = None,
                effort: str = REASONING_EFFORT):
    if model.startswith("claude"):
        load_key()
        import anthropic
        return anthropic.Anthropic(max_retries=6)
    if provider is None:
        raise SystemExit(f"{model} is not a Claude model: pass --provider ({', '.join(PROVIDERS)})")
    return OpenAICompatible(model, provider, effort, tpm=tpm)


def slug(model: str, effort: str = REASONING_EFFORT) -> str:
    """'' for the default Claude model (keeps the original file names), else e.g. '_gpt-oss-120b',
    with the reasoning effort appended when it is not the default ('_gpt-oss-120b_high')."""
    if model == MODEL:
        return ""
    return "_" + re.sub(r"[^A-Za-z0-9.-]+", "-", model.split("/")[-1]) + ("" if effort == REASONING_EFFORT else f"_{effort}")


def cache_path(name: str, text: str, run: int, model: str = MODEL, provider: str | None = None,
               effort: str = REASONING_EFFORT) -> Path:
    """One cached response per (model, provider, effort, prompt version, case text, run). The default
    effort is left out of the key, so responses cached before --effort existed still match."""
    who = model if model == MODEL else f"{provider}:{model}" + ("" if effort == REASONING_EFFORT else f":{effort}")
    tag = hashlib.sha256((who + system_prompt()).encode()).hexdigest()[:10]
    h = hashlib.sha256(text.encode()).hexdigest()[:8]
    return paths.data() / "raw" / "llm" / tag / f"{name}_{h}_run{run}.json"


def rate(client, system: str, text: str, cache: Path) -> dict:
    if cache.exists():
        return json.loads(cache.read_text())
    if isinstance(client, OpenAICompatible):
        out = client.complete(system, text)
    else:
        r = client.messages.parse(model=MODEL, max_tokens=16000, system=system,
                                  messages=[{"role": "user", "content": text}], output_format=Rating)
        out = {"model": r.model, "stop_reason": r.stop_reason,
               "input_tokens": r.usage.input_tokens, "output_tokens": r.usage.output_tokens}
        if r.parsed_output is not None:
            out.update(r.parsed_output.model_dump())
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(out, indent=1))
    return out


def collect_ratings(runs: int, workers: int, dry_run: bool, model: str = MODEL, provider: str | None = None,
                    only: list[str] | None = None, tpm: int | None = None,
                    effort: str = REASONING_EFFORT) -> pd.DataFrame:
    from tools.packets.build import case_card

    cases = pd.read_csv(paths.data() / "cases.csv", dtype=str).fillna("")
    if only:
        cases = cases[cases.case_id.isin(only)]
    system = system_prompt()
    texts = {r.case_id: case_text(case_card(r, "")) for _, r in cases.iterrows()}
    if dry_run:
        cid = cases.case_id.iloc[0]
        print(system, "\n\n----- example case -----\n", texts[cid], sep="")
        if not model.startswith("claude"):
            body = request_body(model, PROVIDERS[provider or "groq"][2], effort, "<system prompt>", "<case text>")
            print(f"\n----- request body for {provider} -----\n" + json.dumps(body, indent=1)[:1500])
        raise SystemExit
    client = make_client(model, provider, tpm, effort)
    jobs = [(cid, k) for cid in texts for k in range(runs)]
    done = [0]

    def one(job):
        cid, k = job
        path = cache_path(cid, texts[cid], k, model, provider, effort)
        cached = path.exists()
        try:
            row = {"case_id": cid, "run": k, **rate(client, system, texts[cid], path)}
        except Exception as e:  # one failed call must not lose the others; a rerun retries it
            row = {"case_id": cid, "run": k, "error": f"{type(e).__name__}: {e}"[:200]}
        done[0] += 1
        if not cached:
            print(f"  {done[0]}/{len(jobs)} {cid} run {k}: "
                  + (f"priority {row.get('priority')}" if "error" not in row else row["error"]), flush=True)
        return row

    with ThreadPoolExecutor(workers) as ex:
        rows = list(ex.map(one, jobs))
    return pd.DataFrame(rows)


def recognition_check(per_run: pd.DataFrame, rel: pd.Series, cvss: pd.Series) -> None:
    """Does the LLM's advantage hold on cases it says it does not recognize? Spearman over the whole list."""
    g = per_run.groupby("case_id")
    pri, rec = g.priority.mean(), g.recognized.mean() > .5
    sp = lambda a, b: a.rank().corr(b.rank())
    for label, m in [("recognized", rec), ("not recognized", ~rec)]:
        idx = rec[m].index.intersection(rel.index)
        if len(idx) > 2:
            print(f"  {label:15} n={len(idx):2}  Spearman with Priority: LLM {sp(pri[idx], rel[idx]):+.2f}, "
                  f"CVSS {sp(cvss[idx], rel[idx]):+.2f}")


def kappas(llm: pd.Series, ratings: pd.DataFrame, cases: pd.Index) -> dict:
    piv = ratings.pivot_table(index="case_id", columns="reviewer", values="priority", aggfunc="first")
    piv = piv.reindex(cases)
    out = {"R1 vs R2": evaluate.weighted_kappa(piv["R1"], piv["R2"])}
    for r in ["R1", "R2"]:
        out[f"LLM vs {r}"] = evaluate.weighted_kappa(llm.reindex(cases), piv[r])
    return out


def table(raw: pd.DataFrame, rel: pd.Series, label: str) -> pd.DataFrame:
    norm = v2.normalized(raw.loc[rel.index])
    scores = {k: v2.combine(norm, w).reindex(rel.index).rename_axis("case_id") for k, w in RANKINGS.items()}
    rows = []
    for name, s in scores.items():
        row = {"cases": label, "ranking": name, f"ndcg@{K}": v2.nd(s, rel), f"ndcg@{K}_by_id": v2.nd(s, rel, ties=False),
               "spearman": s.rank().corr(rel.rank())}
        for ref in ["cvss_only", "llm_only"]:
            if name != ref:
                b = evaluate.bootstrap_diff(s, scores[ref], rel, K, BOOT, ties="average")
                # the observed difference; the bootstrap gives only the interval (its mean can differ in sign)
                row.update({f"minus_{ref}": row[f"ndcg@{K}"] - v2.nd(scores[ref], rel), f"ci_{ref}": f"[{b['ci_low']:+.3f}, {b['ci_high']:+.3f}]",
                            f"p_better_{ref}": b["p_better"]})
        rows.append(row)
    rows.append({"cases": label, "ranking": "random (expected)", f"ndcg@{K}": evaluate.random_ndcg(rel, K)})
    return pd.DataFrame(rows)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--runs", type=int, default=RUNS)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--dry-run", action="store_true", help="print the prompt for one case and stop")
    p.add_argument("--model", default=OPEN_MODEL, help=f"an open-weight model (default {OPEN_MODEL}), or {MODEL} for "
                   "the closed comparison model")
    p.add_argument("--provider", choices=sorted(PROVIDERS), help=f"for an open-weight model (default {OPEN_PROVIDER})")
    p.add_argument("--cases", nargs="+", help="rate only these case IDs (smoke test; no evaluation)")
    p.add_argument("--effort", default=REASONING_EFFORT, choices=["low", "medium", "high"],
                   help="reasoning effort for an open model (default medium; other values get their own files)")
    p.add_argument("--tpm", type=int, help="tokens-per-minute pace for an open model (default: the provider's "
                                           "free-tier-safe value; 0 = no pacing)")
    a = p.parse_args()
    guard.require_frozen()

    if a.provider is None and not a.model.startswith("claude"):
        a.provider = OPEN_PROVIDER
    per_run = collect_ratings(a.runs, a.workers, a.dry_run, a.model, a.provider, a.cases, a.tpm, a.effort)
    if "priority" not in per_run:
        per_run["priority"] = float("nan")
    if "error" in per_run and per_run["error"].notna().any():
        bad = per_run[per_run["error"].notna()]
        print(f"\n{len(bad)} of {len(per_run)} calls failed (first: {bad['error'].iloc[0]}).\n"
              f"Answers so far are cached. Run the same command again to fill in the rest; "
              f"the evaluation runs once every case has all {a.runs} runs.")
        raise SystemExit(1)
    if a.cases:
        cols = [c for c in ["case_id", "run", "priority", "impact", "exploitability", "exposure", "confidence",
                            "recognized", "stop_reason", "input_tokens", "output_tokens", "notes"] if c in per_run]
        print(per_run[cols].to_string(index=False))
        return
    tag = slug(a.model, a.effort)
    if "served_by" in per_run and per_run.served_by.notna().any():
        print(f"served by: {per_run.served_by.value_counts().to_dict()}")
    per_run.drop(columns=[c for c in ["model", "provider"] if c in per_run]).to_csv(
        paths.data() / f"llm_ratings{tag}.csv", index=False)
    ok = per_run.dropna(subset=["priority"])
    failed = per_run[per_run.priority.isna()]
    print(f"{len(ok)}/{len(per_run)} ratings parsed; model {per_run.model.dropna().unique().tolist()}; "
          f"tokens in {per_run.input_tokens.sum():,} out {per_run.output_tokens.sum():,}")
    if len(failed):
        print(f"  no rating for: {failed[['case_id', 'run', 'stop_reason']].to_dict('records')}")

    g = ok.groupby("case_id")
    mean = g[["priority", "impact", "exploitability", "exposure"]].mean()
    spread = g.priority.agg(lambda x: x.max() - x.min())
    print(f"run-to-run: Priority identical across runs in {(spread == 0).mean():.0%} of cases, "
          f"max spread {int(spread.max())}; recognized in {g.recognized.mean().gt(.5).sum()} cases")

    base = features.wide(pd.read_parquet(paths.data() / "features.parquet"))
    raw = base[["cvss", "downloads_30d", "commits_90d", "days_since_release", "prior_advisories"]].join(
        mean.rename(columns=lambda c: f"llm_{c}"))

    r_dev, r_ho = labels.ratings("dev"), labels.ratings("heldout")
    rel_ho = labels.relevance(r_ho)
    rel_all = pd.concat([labels.relevance(r_dev), rel_ho])
    ratings = pd.concat([r_dev, r_ho])

    llm_grade = mean.priority.round().astype(int)
    for label, idx in [("all 40", rel_all.index), ("held-out 26", rel_ho.index)]:
        kp = kappas(llm_grade, ratings, idx)
        print(f"Priority agreement, {label} (quadratic kappa): " + ", ".join(f"{k} {v:.2f}" for k, v in kp.items()))
    print("Hindsight check (all 40):")
    recognition_check(ok, rel_all, base["cvss"])
    claude = paths.data() / "llm_ratings.csv"
    if tag and claude.exists():  # how close is this model to Claude?
        c = pd.read_csv(claude).dropna(subset=["priority"]).groupby("case_id")[["priority", "exposure"]].mean()
        both = mean.index.intersection(c.index)
        print(f"Agreement with Claude Opus 5.5 (all {len(both)}): Priority kappa "
              f"{evaluate.weighted_kappa(llm_grade[both], c.priority.round().astype(int)[both]):.2f}, "
              f"Spearman Priority {mean.priority[both].rank().corr(c.priority[both].rank()):+.2f}, "
              f"Exposure {mean.exposure[both].rank().corr(c.exposure[both].rank()):+.2f}")
    rev = ratings.groupby("case_id")[["impact", "exploitability", "exposure"]].mean()
    print("LLM vs reviewers' mean, Spearman per dimension (all 40): " + ", ".join(
        f"{d} {mean[d].reindex(rev.index).rank().corr(rev[d].rank()):+.2f}" for d in rev.columns))

    out = pd.concat([table(raw, rel_all, "all 40"), table(raw, rel_ho, "held-out 26")])
    out.to_csv(paths.data() / f"llm_results{tag}.csv", index=False)
    for label, t in out.groupby("cases", sort=False):
        print(f"\n== {label} (exploratory) ==\n" + t.drop(columns="cases").to_string(index=False, float_format="%.3f",
                                                                                     na_rep=""))
    print(f"\n-> {paths.data() / f'llm_ratings{tag}.csv'}, {paths.data() / f'llm_results{tag}.csv'}")


if __name__ == "__main__":
    main()
