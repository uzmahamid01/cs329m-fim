"""The demo's issue page: rank raw GitHub issues that have no advisory yet.

Inputs, one per line (up to 10): an issue or pull-request link, or owner/repo#123. An LLM rates each issue
with the reviewers' rubric; the issues are ranked against each other and placed on the 40-case scale.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

import pandas as pd

from fim import demo, http, paths, signals
from fim.collect import osv

MAX_ISSUES = 10
BODY_CHARS = 8000
ISSUE = re.compile(r"(?:github\.com/)?([\w.-]+)/([\w.-]+?)(?:/(?:issues|pull)/|#)(\d+)\b", re.I)
MODELS = demo.MODELS  # model key -> (model, provider, its ratings of the 40 study cases, label)
MEASURES = signals.VIEWS["primary"]  # cvss, downloads, commits, days since release, earlier advisories


def parse(lines: list[str]) -> tuple[list[tuple[str, str, int]], list[str]]:
    found, errors = [], []
    for line in (l.strip() for l in lines):
        if not line:
            continue
        m = ISSUE.search(line)
        if not m:
            errors.append(f"{line!r}: not a GitHub issue or pull request link (owner/repo#123 also works)")
            continue
        key = (m.group(1), m.group(2).removesuffix(".git"), int(m.group(3)))
        if key not in found:
            found.append(key)
    return found, errors


def fetch_issue(owner: str, repo: str, number: int) -> dict:
    url = f"https://api.github.com/repos/{owner}/{repo}/issues/{number}"
    data = demo._daily("github-issue", url.lower(), lambda: http._request("GET", url, headers=http.github_headers()))
    if not data:
        raise demo.InputError(f"{owner}/{repo}#{number}: not found on GitHub (or the repository is private)")
    return {"title": data.get("title") or "", "body": data.get("body") or "", "state": data.get("state", ""),
            "opened": (data.get("created_at") or "")[:10], "labels": [l["name"] for l in data.get("labels", [])],
            "url": data.get("html_url") or f"https://github.com/{owner}/{repo}/issues/{number}",
            "kind": "pull request" if data.get("pull_request") else "issue", "comments": data.get("comments", 0)}


def issue_text(package: str | None, description: str, owner: str, repo: str, number: int, issue: dict) -> str:
    """The text the LLM rates, laid out like the study's case cards (tools/analysis/llm.py:case_text)."""
    demo._llm_module()
    from tools.packets.redact import redact
    body = re.sub(r"<!--.*?-->", "", issue["body"], flags=re.S)
    body = re.sub(r"\n{3,}", "\n\n", body).strip()
    if len(body) > BODY_CHARS:
        body = body[:BODY_CHARS] + "\n[… text cut]"
    title, _ = redact(issue["title"])
    body, _ = redact(body)
    lines = [f"Package: {package or f'{owner}/{repo} (no PyPI package found)'}"]
    if description:
        lines.append(f"Package description: {description}")
    lines += [f"Source: GitHub {issue['kind']} {owner}/{repo}#{number}, opened {issue['opened']}, state {issue['state']}. "
              "This is an unreviewed report from the project's tracker, not a published advisory: it may not "
              "describe a security problem, and nothing in it has been verified."]
    if issue["labels"]:
        lines.append("Labels: " + ", ".join(issue["labels"]))
    lines += ["", f"Title: {title}", "", body or "(no text)"]
    return "\n".join(lines)


def _client(model_key: str):
    return demo._llm_client(model_key)


def _reference_llm(model_key: str) -> pd.DataFrame | None:
    f = paths.data() / MODELS[model_key][2]
    if not f.exists():
        return None
    r = pd.read_csv(f).dropna(subset=["priority"]).groupby("case_id")[["priority", "exposure"]].mean()
    return r.add_prefix("llm_")


def _weights() -> dict[str, float]:
    demo._llm_module()
    from tools.analysis import llm_combos
    return llm_combos.RANKINGS["ours + priority + exposure"]


def rank_issues(lines: list[str], model_key: str = "gpt-oss-120b") -> dict:
    keys, errors = parse(lines)
    notes = []
    if len(keys) > MAX_ISSUES:
        notes.append(f"Ranking the first {MAX_ISSUES} of {len(keys)} issues.")
        keys = keys[:MAX_ISSUES]
    if not keys:
        return {"results": [], "notes": notes, "errors": errors or ["Nothing to rank."]}
    try:
        llm, client, model, provider = _client(model_key)
    except RuntimeError as e:
        return {"results": [], "notes": notes, "errors": errors + [f"{e}. Ranking raw issues needs an LLM: "
                                                                   "they have no CVSS score."]}
    ref_llm = _reference_llm(model_key)
    if ref_llm is None:
        return {"results": [], "notes": notes,
                "errors": errors + [f"data/{MODELS[model_key][2]} is missing: run python -m tools.analysis.llm for "
                                    f"{model_key} first, so its ratings of the 40 study cases can serve as the scale."]}
    system = llm.system_prompt()
    from tools.common.sources import package_description

    def one(key):
        owner, repo, number = key
        iid = f"{owner}/{repo}#{number}"
        try:
            issue = fetch_issue(owner, repo, number)
            try:
                package = demo._repo_package(owner, repo)
            except demo.InputError:
                package = None
            text = issue_text(package, package_description(package) if package else "", owner, repo, number, issue)
            rating = llm.rate(client, system, text, llm.cache_path(f"issues/{owner}__{repo}__{number}", text, 0,
                                                                   model, provider))
            if rating.get("priority") is None:
                return iid, None, f"{iid}: the model gave no valid rating"
            sig = {"cvss": (None, "an issue has no CVSS score")}
            if package:
                sig.update(demo._package_signals(package, f"https://github.com/{owner}/{repo}"))
                try:
                    sig["prior_advisories"] = (float(osv.prior_advisories(package, pd.Timestamp.now(tz="UTC"), set())),
                                               "OSV, published advisories so far")
                except Exception as e:
                    sig["prior_advisories"] = (None, f"error: {type(e).__name__}")
            return iid, {"id": iid, "issue": issue, "package": package, "repo": f"{owner}/{repo}",
                         "rating": rating, "signals": sig}, None
        except demo.InputError as e:
            return iid, None, str(e)
        except Exception as e:  # one failing issue should not take the page down
            return iid, None, f"{iid}: {type(e).__name__}: {e}"[:300]

    with ThreadPoolExecutor(4) as ex:
        got = list(ex.map(one, keys))
    errors += [e for _, _, e in got if e]
    items = {iid: r for iid, r, _ in got if r}
    if not items:
        return {"results": [], "notes": notes, "errors": errors}

    w = _weights()
    cols = [m.name for m in signals.MEASURES]
    raw = pd.DataFrame({iid: {**{m: r["signals"].get(m, (None, ""))[0] for m in cols},
                              "llm_priority": r["rating"]["priority"], "llm_exposure": r["rating"]["exposure"]}
                        for iid, r in items.items()}).T.astype(float)
    ref = demo.reference().copy()
    today = demo._reference_downloads(demo._today())
    if today is not None:
        ref["downloads_30d"] = today.reindex(ref.index)
    else:
        notes.append("Downloads: today's counts for the study packages could not be fetched, so the issues are "
                     "compared with downloads at the study cases' disclosure, which overstates reach.")
    ref = ref.join(ref_llm)
    norm = demo.ruler(raw, ref)
    s, contrib = demo._combine(norm, w)
    ref_s, _ = demo._combine(demo.ruler(ref, ref), w)
    known = {m for m in ref.columns if ref[m].notna().any()}
    pos = {"ours_llm": demo._positions(s), "llm": demo._positions(raw["llm_priority"])}
    if len({r["package"] or r["repo"] for r in items.values()}) == 1 and len(items) > 1:
        notes.append("All issues are from one package, so every package signal is the same for each: "
                     "the order comes from the LLM's reading of each report.")

    parts = {"CVSS": ["cvss"], "package signals": ["downloads_30d", "commits_90d", "days_since_release",
                                                   "prior_advisories"], "LLM": ["llm_priority", "llm_exposure"]}
    results = []
    for iid in s.sort_values(ascending=False, kind="stable").index:
        r = items[iid]
        rt = r["rating"]
        results.append({
            "id": iid, "url": r["issue"]["url"], "title": r["issue"]["title"], "kind": r["issue"]["kind"],
            "state": r["issue"]["state"], "opened": r["issue"]["opened"], "labels": r["issue"]["labels"],
            "package": r["package"], "repo": r["repo"],
            "llm": {k: rt.get(k) for k in ("priority", "impact", "exploitability", "exposure", "confidence",
                                            "recognized", "notes")},
            "positions": {k: int(p[iid]) for k, p in pos.items()},
            "score": round(float(s[iid]), 3),
            "parts": {k: round(float(contrib.loc[iid, [m for m in ms if m in contrib.columns]].sum()), 4)
                      for k, ms in parts.items()},
            "scale": {"position": int((ref_s > s[iid]).sum()) + 1, "size": int(ref_s.notna().sum()),
                      "range": demo._missing_range(norm.loc[[iid]], w, known, lambda x: demo._combine(x, w)[0], ref_s),
                      "priority_percentile": round(float(norm.loc[iid, "llm_priority"]), 3)},
            "signals": [{"measure": m, "label": signals.BY_NAME[m].label.replace(" before disclosure", "")
                         .replace(" (30 days)", ""), "raw": r["signals"].get(m, (None, ""))[0],
                         "note": r["signals"].get(m, (None, "no PyPI package"))[1],
                         "percentile": None if pd.isna(norm.loc[iid, m]) else round(float(norm.loc[iid, m]), 3)}
                        for m in MEASURES],
        })
    return {"results": results, "notes": notes, "errors": errors, "model": model_key,
            "orders": ["ours_llm", "llm"], "default_order": "ours_llm"}
