"""Write a short evidence summary for each case with an LLM, and check every claim in it against the advisory
and the signal values.

Run:    python -m tools.summaries.build [--model openai/gpt-oss-120b] [--effort medium] [--cases C001 C018]
Writes: data/summaries.json (shown by `fim feed`). Answers are cached under data/raw/llm_summaries/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Literal

import pandas as pd
import yaml
from pydantic import BaseModel

from fim import features, paths, signals
from fim import score as scoring
from tools.analysis import llm

VIEW = "primary"
DEFAULT_MODEL, DEFAULT_PROVIDER = "openai/gpt-oss-120b", "groq"


class Claim(BaseModel):
    claim: str
    source: Literal["advisory", "signals"]
    quote: str = ""    # advisory claims: verbatim words from the advisory
    measure: str = ""  # signal claims: one of the measure keys in the evidence
    value: str = ""    # signal claims: the value as given in the evidence


class Summary(BaseModel):
    summary: str
    claims: list[Claim]


SYSTEM = """You write short evidence summaries for maintainers who must decide which security fixes to do first.
You get one historical, already-fixed vulnerability in a Python package: the advisory text, and the signal values
a transparent scoring system used to rank it among 40 such cases.

Write a summary of 2 to 4 plain sentences: what the bug lets an attacker do, what the attacker needs, which users are
affected, and why the scoring system placed the case where it did. Use only the evidence given. Do not add facts,
numbers, severity labels or advice that are not in the evidence. If the advisory does not say something, do not guess.

Then list every factual claim the summary makes, one entry each:
- a claim from the advisory: source "advisory", and in "quote" copy the supporting words exactly as they appear in
  the advisory text (at most 25 words; use "..." to join two exact pieces);
- a claim from the signals or the ranking: source "signals", "measure" set to one of the measure keys shown in
  brackets, and "value" copied as shown.

Answer with one JSON object: {"summary": "...", "claims": [{"claim": "...", "source": "advisory" or "signals",
"quote": "...", "measure": "...", "value": "..."}]}. Use "" for fields that do not apply."""


# ---------- evidence ----------

def _fmt(x: float) -> str:
    return f"{x:,.0f}" if float(x).is_integer() or abs(x) >= 100 else f"{x:.2f}"


def ranked() -> tuple[pd.DataFrame, pd.Series, pd.DataFrame, pd.DataFrame]:
    """The feed's ranking: all cases together, primary view, frozen weights."""
    cfg = yaml.safe_load((paths.configs() / "weights.yaml").read_text())
    raw = features.wide(pd.read_parquet(paths.data() / "features.parquet"))[signals.VIEWS[VIEW]]
    norm = scoring.normalize(raw, cfg.get("normalization", "rank"))
    s, contrib = scoring.score(norm, cfg["weights"], cfg.get("missing", "redistribute"), signals.VIEWS[VIEW])
    return raw, s, contrib, norm


def signal_facts(cid: str, raw: pd.DataFrame, s: pd.Series, contrib: pd.DataFrame) -> dict[str, dict]:
    """Per measure: the numbers a claim about it may use."""
    n = len(s)
    facts = {"ranking": {"label": "Our ranking", "numbers": [float(s.rank(ascending=False, method="min")[cid]), n,
                                                               round(float(s[cid]), 3)],
                         "text": f"position {int(s.rank(ascending=False, method='min')[cid])} of {n}, "
                                 f"combined score {s[cid]:.3f}"}}
    for m in signals.VIEWS[VIEW]:
        meas = signals.BY_NAME[m]
        pos = int(raw[m].rank(ascending=meas.direction == signals.LOWER, method="min")[cid])
        v = raw.loc[cid, m]
        facts[m] = {"label": meas.label, "numbers": [float(v), pos, n, round(float(contrib.loc[cid, m]), 3)],
                    "text": f"{_fmt(v)}; position {pos} of {n} (1 = most urgent on this signal, "
                            f"{signals.direction_text(meas)}); adds {contrib.loc[cid, m]:.3f} to the score"}
    return facts


def evidence(card: dict, facts: dict) -> tuple[str, str]:
    adv = llm.case_text(card)
    lines = [f"[ranking] {facts['ranking']['label']}: {facts['ranking']['text']}"]
    lines += [f"[{m}] {f['label']}: {f['text']}" for m, f in facts.items() if m != "ranking"]
    return adv, "ADVISORY\n" + adv + "\n\nSIGNALS USED BY THE SCORING SYSTEM\n" + "\n".join(lines)


# ---------- the check ----------

MULT = {"thousand": 1e3, "k": 1e3, "million": 1e6, "m": 1e6, "billion": 1e9, "b": 1e9}
NUM = re.compile(r"(?<![\w.])(\d[\d,]*(?:\.\d+)?)(?:\s*(thousand|million|billion|[kmb])\b)?", re.I)


def numbers(text: str) -> list[float]:
    out = []
    for m in NUM.finditer(text):
        try:
            x = float(m.group(1).replace(",", ""))
        except ValueError:
            continue
        out.append(x * MULT.get((m.group(2) or "").lower(), 1))
    return out


def close(x: float, pool: list[float]) -> bool:
    """Equal, or equal after the rounding a sentence would use (10,412,331 -> 10.4 million)."""
    return any(abs(x - y) <= max(0.051 * abs(y), 0.0051) for y in pool)


def norm_text(t: str) -> str:
    t = t.lower().replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"').replace("–", "-").replace("—", "-")
    t = re.sub(r"[`*_#>]", "", t)
    return re.sub(r"\s+", " ", t).strip(" .,;:")


def quote_found(quote: str, advisory: str) -> bool:
    pieces = [norm_text(p) for p in re.split(r"\.\.\.|…", quote) if norm_text(p)]
    return bool(pieces) and all(p in norm_text(advisory) for p in pieces)


def check(s: Summary, advisory: str, prompt: str, facts: dict) -> dict:
    claims, ok_all = [], True
    for c in s.claims:
        if c.source == "advisory":
            ok = quote_found(c.quote, advisory)
            why = "" if ok else "quote not found in the advisory"
        else:
            f = facts.get(c.measure)
            # numbers that belong to the measure's label or the scale note, not to its value:
            # "Downloads (30 days before disclosure)", "(1 = most urgent on this signal, ...)"
            text = re.sub(r"\(1 = most urgent[^)]*\)", "", c.value or c.claim)
            text = re.sub(r"\b(?:30|90) days\b", "", text.replace(f.get("label", ""), "") if f else text)
            nums = numbers(text)
            if f is None:
                ok, why = False, f"unknown measure {c.measure!r}"
            else:
                bad = [x for x in nums if not close(x, f["numbers"])]
                ok, why = not bad, (f"{', '.join(_fmt(x) for x in bad)} does not match {c.measure}" if bad else "")
        ok_all &= ok
        claims.append({**c.model_dump(), "supported": ok, "why": why})
    pool = numbers(prompt)
    unmatched = sorted({_fmt(x) for x in numbers(s.summary) if not close(x, pool)})
    return {"summary": s.summary, "claims": claims, "numbers_not_in_evidence": unmatched,
            "verified": ok_all and not unmatched and bool(claims)}


# ---------- calling the model ----------

def parse(content: str) -> Summary:
    m = re.search(r"\{.*\}", content, re.S)
    if not m:
        raise ValueError("no JSON object in the answer")
    return Summary.model_validate_json(m.group(0))


def cache_path(cid: str, prompt: str, model: str, provider: str, effort: str) -> Path:
    tag = hashlib.sha256(f"{provider}:{model}:{effort}:{SYSTEM}".encode()).hexdigest()[:10]
    return paths.data() / "raw" / "llm_summaries" / tag / f"{cid}_{hashlib.sha256(prompt.encode()).hexdigest()[:8]}.json"


def ask(client: llm.OpenAICompatible, prompt: str) -> dict:
    body = {"model": client.model, "temperature": 0, "max_tokens": 6000, "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}]}
    if client.effort_param == "reasoning":
        body["reasoning"] = {"effort": client.effort}
    else:
        body["reasoning_effort"] = client.effort
    usage = {"input_tokens": 0, "output_tokens": 0}
    for _ in range(3):  # a malformed answer is retried, then recorded as missing
        r = client._post(body)
        r.raise_for_status()
        data = r.json()
        u = data.get("usage") or {}
        usage = {"input_tokens": usage["input_tokens"] + u.get("prompt_tokens", 0),
                 "output_tokens": usage["output_tokens"] + u.get("completion_tokens", 0)}
        try:
            return {"answer": parse(data["choices"][0]["message"].get("content") or "").model_dump(), **usage}
        except ValueError:
            continue
    return {"answer": None, **usage}


def main() -> None:
    from tools.packets.build import case_card

    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--provider", default=DEFAULT_PROVIDER, choices=sorted(llm.PROVIDERS))
    p.add_argument("--effort", default="medium", choices=["low", "medium", "high"])
    p.add_argument("--cases", nargs="+", help="only these case IDs (a smoke test)")
    p.add_argument("--workers", type=int, default=2)
    a = p.parse_args()

    cases = pd.read_csv(paths.data() / "cases.csv", dtype=str).fillna("")
    if a.cases:
        cases = cases[cases.case_id.isin(a.cases)]
    raw, s, contrib, _ = ranked()
    client = llm.OpenAICompatible(a.model, a.provider, a.effort)

    def one(row) -> tuple[str, dict]:
        cid = row.case_id
        facts = signal_facts(cid, raw, s, contrib)
        advisory, prompt = evidence(case_card(row, ""), facts)
        path = cache_path(cid, prompt, a.model, a.provider, a.effort)
        if path.exists():
            out = json.loads(path.read_text())
        else:
            try:
                out = ask(client, prompt)
            except Exception as e:  # one failed call must not lose the others; a rerun retries it
                return cid, {"error": f"{type(e).__name__}: {e}"[:200]}
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(out, indent=1))
            print(f"  {cid}: {'ok' if out['answer'] else 'no valid answer'}", flush=True)
        if not out["answer"]:
            return cid, {"error": "no valid JSON answer after 3 tries"}
        return cid, {**check(Summary(**out["answer"]), advisory, prompt, facts),
                     "input_tokens": out["input_tokens"], "output_tokens": out["output_tokens"]}

    with ThreadPoolExecutor(a.workers) as ex:
        results = dict(ex.map(one, [r for _, r in cases.iterrows()]))

    failed = {k: v["error"] for k, v in results.items() if "error" in v}
    done = {k: v for k, v in results.items() if "error" not in v}
    if failed:
        print(f"{len(failed)} cases without a summary (first: {next(iter(failed.values()))}); rerun to retry them")
    claims = [c for v in done.values() for c in v["claims"]]
    print(f"{len(done)} summaries; claims supported {sum(c['supported'] for c in claims)}/{len(claims)}; "
          f"fully verified {sum(v['verified'] for v in done.values())}/{len(done)}; "
          f"tokens in {sum(v['input_tokens'] for v in done.values()):,} out {sum(v['output_tokens'] for v in done.values()):,}")
    for cid, v in done.items():
        if not v["verified"]:
            issues = [c["why"] for c in v["claims"] if not c["supported"]] + \
                     [f"number {x} not in the evidence" for x in v["numbers_not_in_evidence"]]
            print(f"  {cid} not verified: {'; '.join(issues) or 'no claims listed'}")
    if a.cases:
        for cid, v in done.items():
            print(f"\n{cid}: {v['summary']}")
        return
    out = {"model": a.model, "provider": a.provider, "effort": a.effort, "view": VIEW, "cases": done}
    (paths.data() / "summaries.json").write_text(json.dumps(out, indent=1))
    print(f"-> {paths.data() / 'summaries.json'} (shown by `fim feed`)")


if __name__ == "__main__":
    main()
