"""The live demo: rank advisories or packages a user pastes in, several ways side by side.

Inputs, one per line: an advisory ID, `package==version`, a package name (checked at its latest release) or a
GitHub repository link. Each signal is measured today and placed on a percentile scale built from the 40
study cases. The LLM reader (gpt-oss-120b on Groq, or Claude) is optional.
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

import numpy as np
import pandas as pd
import yaml
from packaging.version import InvalidVersion, Version

from fim import cases as caselist, features, http, paths, score as scoring, signals
from fim.collect import depsdev, osv, pypi, scorecard

MAX_ADVISORIES = 60
LLM_MAX = 25  # advisories sent to the LLM per request; the rest keep the non-LLM orders
# model key -> (model, provider, the same model's ratings of the 40 study cases, label)
MODELS = {
    "gpt-oss-120b": ("openai/gpt-oss-120b", "groq", "llm_ratings_gpt-oss-120b.csv", "gpt-oss-120b"),
    "claude": ("claude-opus-5-5", None, "llm_ratings.csv", "Claude"),
}
DEFAULT_MODEL = "gpt-oss-120b"
REF_DOWNLOADS_MIN_SHARE = 0.75  # below this, fall back to the study's disclosure-day downloads
ID = re.compile(r"\b(GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|CVE-\d{4}-\d{4,}|PYSEC-\d{4}-\d+)\b", re.I)
REPO = re.compile(r"github\.com/([\w.-]+)/([\w.-]+)", re.I)
SPEC = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:==\s*([\w.+!-]+))?$")


class InputError(ValueError):
    pass


def _today() -> str:
    return pd.Timestamp.now(tz="UTC").strftime("%Y-%m-%d")


def _daily(namespace: str, key: str, fetch):
    """Cache for one day: live signals should be today's, but repeat clicks shouldn't refetch."""
    return http.cached(f"demo-{namespace}", f"{key}|{_today()}", fetch)


def _cfg() -> dict:
    return yaml.safe_load((paths.configs() / "weights.yaml").read_text())


def _settings() -> dict:
    return yaml.safe_load((paths.configs() / "settings.yaml").read_text())


# ---------- resolving inputs to advisories ----------

def _canon_id(s: str) -> str:
    return s.upper() if not s.upper().startswith("GHSA") else "GHSA" + s[4:].lower()


def _pypi_names(v: dict) -> list[str]:
    return [a["package"]["name"] for a in v.get("affected", [])
            if (a.get("package") or {}).get("ecosystem") == "PyPI"]


@lru_cache(maxsize=1)
def _dump_index() -> tuple[dict, dict]:
    """alias -> PyPI record ids, and repo -> package counts, from the cached OSV PyPI dump."""
    by_alias: dict[str, list[str]] = {}
    by_repo: dict[str, Counter] = {}
    for rec in osv.pypi_dump():
        for a in osv.alias_group(rec):
            by_alias.setdefault(a.upper(), []).append(rec["id"])
        repo = osv.github_repo(rec)
        if repo:
            by_repo.setdefault(repo.lower(), Counter()).update(_pypi_names(rec))
    return by_alias, by_repo


def _advisory(osv_id: str) -> dict:
    """The PyPI OSV record for an ID, following aliases (a CVE record itself names no PyPI package)."""
    v = osv.vuln(osv_id)
    if v and _pypi_names(v):
        return v
    ids = list((v or {}).get("aliases", [])) + _dump_index()[0].get(osv_id.upper(), [])
    for other in sorted(set(ids), key=lambda i: (not i.startswith("GHSA"), i)):
        w = osv.vuln(other)
        if w and _pypi_names(w):
            return w
    raise InputError(f"{osv_id}: no PyPI advisory found in OSV")


def _live_vulns(package: str) -> list[dict]:
    def fetch():
        out, token = [], None
        while True:
            body = {"package": {"name": package, "ecosystem": "PyPI"}, **({"page_token": token} if token else {})}
            page = http._request("POST", f"{osv.API}/query", json_body=body) or {}
            out.extend(page.get("vulns", []))
            token = page.get("next_page_token")
            if not token:
                return out
    return _daily("osv", package.lower(), fetch)


def _affects(v: dict, package: str, version: str) -> bool:
    try:
        ver = Version(version)
        for intro, fixed, last in osv.version_ranges(v, package):
            if intro and ver < Version(intro):
                continue
            if fixed and ver >= Version(fixed):
                continue
            if last and ver > Version(last):
                continue
            return True
        return any(version in a.get("versions", []) for a in v.get("affected", []))
    except InvalidVersion:
        return True


def _package_advisories(package: str, version: str | None) -> tuple[list[dict], str]:
    if not pypi.project(package):
        raise InputError(f"{package}: not found on PyPI")
    vulns = [v for v in _live_vulns(package) if not v.get("withdrawn")]
    groups: dict[frozenset, dict] = {}
    for v in vulns:  # one record per bug: GHSA and PYSEC copies are aliases of each other
        key = frozenset(a.upper() for a in osv.alias_group(v))
        hit = next((k for k in groups if k & key), None)
        if hit is None:
            groups[key] = v
        elif v["id"].startswith("GHSA") and not groups[hit]["id"].startswith("GHSA"):
            groups[hit] = v
    uniq = sorted(groups.values(), key=osv.disclosure_date, reverse=True)
    if version:
        chosen = [v for v in uniq if _affects(v, package, version)]
        return chosen, f"{package}=={version}: {len(chosen)} of {len(uniq)} known advisories affect this version"
    latest = _latest_version(package)
    if latest is None:
        raise InputError(f"{package}: could not read its latest release from PyPI; enter package==version")
    chosen = [v for v in uniq if _affects(v, package, latest)]
    note = (f"{package}: checked against the latest release, {latest}. {len(chosen)} of {len(uniq)} known "
            f"advisories affect it" + ("" if chosen else " (all are fixed)") +
            ". Enter package==your-version to check the version you run.")
    return chosen, note


def _repo_package(owner: str, repo: str) -> str:
    url = f"https://github.com/{owner}/{repo.removesuffix('.git')}"
    for guess in (repo, repo.lower(), repo.replace("_", "-")):
        r = pypi.repo_url(guess) if pypi.project(guess) else None
        if r and r.lower() == url.lower():
            return pypi.project(guess)["info"]["name"]
    counts = _dump_index()[1].get(url.lower())
    if counts:
        return counts.most_common(1)[0][0]
    raise InputError(f"{url}: no PyPI package found for this repository; enter the package name instead")


def resolve(lines: list[str]) -> tuple[list[tuple[dict, str]], list[str], list[str]]:
    """Return ([(advisory, package)], notes, errors)."""
    found: dict[str, tuple[dict, str]] = {}
    notes, errors = [], []
    for line in (l.strip() for l in lines):
        if not line:
            continue
        try:
            ids = ID.findall(line)
            if ids:
                v = _advisory(_canon_id(ids[0]))
                items = [(v, _pypi_names(v)[0])]
            elif (m := REPO.search(line)):
                pkg = _repo_package(m.group(1), m.group(2))
                vs, note = _package_advisories(pkg, None)
                notes.append(f"{line} → PyPI package {pkg}. {note}")
                items = [(v, pkg) for v in vs]
            elif (m := SPEC.match(line)):
                vs, note = _package_advisories(m.group(1), m.group(2))
                notes.append(note)
                items = [(v, m.group(1)) for v in vs]
            else:
                raise InputError(f"{line!r}: not an advisory ID, a package name or a GitHub repo link")
            for v, pkg in items:
                group = osv.alias_group(v)
                if not any(group & osv.alias_group(w) for w, _ in found.values()):
                    found[v["id"]] = (v, pkg)
        except InputError as e:
            errors.append(str(e))
        except Exception as e:  # a failing source should not take the page down
            errors.append(f"{line!r}: lookup failed ({type(e).__name__}: {e})"[:300])
    items = list(found.values())
    if len(items) > MAX_ADVISORIES:
        notes.append(f"Showing the first {MAX_ADVISORIES} of {len(items)} advisories.")
        items = items[:MAX_ADVISORIES]
    return items, notes, errors


# ---------- measuring (today) ----------

def _downloads_last_month(package: str) -> int | None:
    url = f"https://pypistats.org/api/packages/{package.lower()}/recent"
    data = _daily("pypistats", url, lambda: http._request("GET", url))
    return (data or {}).get("data", {}).get("last_month")


def _commits_90d(repo_url: str) -> int | None:
    owner_repo = repo_url.rstrip("/").split("github.com/")[-1]
    since = (pd.Timestamp.now(tz="UTC") - pd.Timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def fetch():
        r = http._session.get(f"https://api.github.com/repos/{owner_repo}/commits",
                              params={"since": since, "per_page": 1}, headers=http.github_headers(), timeout=30)
        if r.status_code in (404, 409):  # missing or empty repo
            return 0 if r.status_code == 409 else None
        r.raise_for_status()
        last = re.search(r'[?&]page=(\d+)>; rel="last"', r.headers.get("Link", ""))
        return int(last.group(1)) if last else len(r.json())
    return _daily("github", owner_repo.lower(), fetch)


def _pypi_today(package: str) -> dict | None:
    url = f"https://pypi.org/pypi/{package}/json"
    return _daily("pypi", url, lambda: http._request("GET", url))


def _latest_version(package: str) -> str | None:
    return ((_pypi_today(package) or {}).get("info") or {}).get("version")


def _days_since_release(package: str) -> int | None:
    data = _pypi_today(package)
    times = [pd.Timestamp(f["upload_time_iso_8601"]) for files in (data or {}).get("releases", {}).values()
             for f in files if f.get("upload_time_iso_8601")]
    return (pd.Timestamp.now(tz="UTC") - max(times)).days if times else None


@lru_cache(maxsize=256)
def _package_signals(package: str, repo: str | None) -> dict[str, tuple[float | None, str]]:
    def safe(fn, note=""):
        try:
            x = fn()
            return (None if x is None else float(x)), (note if x is not None else "not available")
        except Exception as e:
            return None, f"error: {type(e).__name__}"
    ver = None
    out = {
        "downloads_30d": safe(lambda: _downloads_last_month(package), "pypistats, last month"),
        "days_since_release": safe(lambda: _days_since_release(package), "PyPI, today"),
    }
    try:
        ver = depsdev.default_version(package)
    except Exception:
        pass
    out["dependents"] = safe(lambda: depsdev.dependents(package, ver) if ver else None, f"deps.dev, version {ver}")
    if repo:
        out["commits_90d"] = safe(lambda: _commits_90d(repo), "GitHub, last 90 days")
        out["scorecard"] = safe(lambda: scorecard.mean_score(repo, _settings()["scorecard_checks"])[0], "Scorecard, latest")
    else:
        out["commits_90d"] = out["scorecard"] = (None, "no GitHub repository found")
    return out


def measure(v: dict, package: str) -> dict:
    repo = pypi.repo_url(package) or osv.github_repo(v)
    cvss, kind = osv.cvss_base(v)
    if cvss is None:  # PYSEC copies often carry no vector; the GHSA alias usually does
        for alias in v.get("aliases", []):
            if alias.startswith("GHSA") and (w := osv.vuln(alias)):
                cvss, kind = osv.cvss_base(w)
                if cvss is not None:
                    break
    disclosed = osv.disclosure_date(v)
    sig = {"cvss": (cvss, kind or "no CVSS vector")}
    try:
        n = osv.prior_advisories(package, disclosed, osv.alias_group(v))
        sig["prior_advisories"] = (float(n), "OSV, before this advisory")
    except Exception as e:
        sig["prior_advisories"] = (None, f"error: {type(e).__name__}")
    sig.update(_package_signals(package, repo))
    sig["net_votes"] = (None, "not collected in the demo")
    return {
        "id": v["id"], "package": package, "repo": repo,
        "aliases": [a for a in v.get("aliases", []) if a.startswith("CVE")][:2],
        "summary": v.get("summary") or (v.get("details") or "")[:160],
        "disclosed": disclosed.strftime("%Y-%m-%d"),
        "fixed": ", ".join(osv.fixed_versions(v, package)),
        "signals": sig,
    }


# ---------- scoring on the fixed ruler ----------

@lru_cache(maxsize=1)
def reference() -> pd.DataFrame:
    """Raw values of the 40 study cases (as of disclosure). Votes are left out: none were collected."""
    feats = pd.read_parquet(paths.data() / "features.parquet")
    return features.wide(feats)


def ruler(raw: pd.DataFrame, ref: pd.DataFrame) -> pd.DataFrame:
    """Percentile of each value among the reference cases (mid-rank for ties), oriented 1 = most urgent."""
    out = pd.DataFrame(index=raw.index, columns=raw.columns, dtype=float)
    for col in raw.columns:
        r = ref[col].dropna().to_numpy(dtype=float)
        x = raw[col].astype(float)
        if len(r) == 0:
            continue
        p = x.map(lambda v: np.nan if pd.isna(v) else ((r < v).sum() + 0.5 * (r == v).sum()) / len(r))
        higher = col not in signals.BY_NAME or signals.BY_NAME[col].direction == signals.HIGHER
        out[col] = p if higher else 1 - p
    return out


@lru_cache(maxsize=2)
def _reference_downloads(day: str) -> pd.Series | None:
    """The 40 study packages' downloads last month, fetched today (one cached fetch per package per day).
    None when too few succeed, so the caller can fall back and say so."""
    pkgs = caselist.load().set_index("case_id")["package"]

    def get(p):
        try:
            return _downloads_last_month(p)
        except Exception:
            return None
    with ThreadPoolExecutor(4) as ex:
        got = dict(zip(pkgs.unique(), ex.map(get, pkgs.unique())))
    today = pkgs.map(got).astype(float)
    return today if today.notna().mean() >= REF_DOWNLOADS_MIN_SHARE else None


# ---------- the LLM rater (exploratory; code lives in tools/analysis/llm.py) ----------

def _llm_module():
    """tools/ is not part of the installed package; the demo already runs from the repo root (it reads
    data/ and configs/ there), so make that root importable."""
    root = str(paths.root())
    if root not in sys.path:
        sys.path.insert(0, root)
    from tools.analysis import llm
    return llm


def _llm_client(model_key: str = DEFAULT_MODEL):
    """(llm module, client, model, provider) or raise RuntimeError with a message for the page."""
    if model_key not in MODELS:
        raise InputError(f"unknown model {model_key!r}; choose one of {', '.join(MODELS)}")
    model, provider, _, label = MODELS[model_key]
    llm = _llm_module()
    if provider is None:
        try:
            import anthropic  # noqa: F401
        except ImportError:
            raise RuntimeError(f"LLM orders unavailable: {label} needs the extra:  uv pip install -e '.[llm]'")
    try:
        return llm, llm.make_client(model, provider), model, provider
    except SystemExit:
        key = "ANTHROPIC_API_KEY" if provider is None else llm.PROVIDERS[provider][1]
        raise RuntimeError(f"LLM orders unavailable: set {key} or put it in fim/.env")


def card(v: dict, package: str) -> dict:
    """The same blinded card the reviewers and the study's LLM run saw (tools/packets/build.py:case_card),
    built from a live OSV record: no IDs, no CVSS, severity statements removed, fix links only."""
    _llm_module()
    from tools.common.sources import cwe_list, package_description
    from tools.packets.redact import fix_links, redact
    title, _ = redact(v.get("summary") or "")
    details, _ = redact(v.get("details") or "")
    refs = [{"type": r.get("type", ""), "url": r.get("url", "")} for r in v.get("references", [])]
    ranges = osv.version_ranges(v, package)
    return {"package": package, "description": package_description(package),
            "disclosed": osv.disclosure_date(v).strftime("%Y-%m-%d"),
            "affected": osv.affected_text(ranges) if ranges else "", "fixed": ", ".join(osv.fixed_versions(v, package)),
            "cwes": cwe_list((v.get("database_specific") or {}).get("cwe_ids", [])),
            "title": title, "details": details, "fixes": fix_links(refs)}


def llm_ratings(items: list[tuple[dict, str]], model_key: str = DEFAULT_MODEL) -> dict[str, dict]:
    """The LLM's rating per advisory ID (one run each, cached under data/raw/llm/<model+prompt>/demo/)."""
    llm, client, model, provider = _llm_client(model_key)
    system = llm.system_prompt()

    def one(item):
        v, pkg = item
        try:
            text = llm.case_text(card(v, pkg))
            r = llm.rate(client, system, text, llm.cache_path(f"demo/{v['id']}", text, 0, model, provider))
            return v["id"], (r if r.get("priority") is not None else None)
        except Exception:
            return v["id"], None
    with ThreadPoolExecutor(6) as ex:
        return {k: r for k, r in ex.map(one, items[:LLM_MAX]) if r}


@lru_cache(maxsize=4)
def _llm_reference(model_key: str = DEFAULT_MODEL) -> pd.DataFrame | None:
    """The same model's ratings of the 40 study cases (mean of its runs), the ruler for its ratings."""
    f = paths.data() / MODELS[model_key][2]
    if not f.exists():
        return None
    r = pd.read_csv(f).dropna(subset=["priority"]).groupby("case_id")[["priority", "exposure"]].mean()
    return r.add_prefix("llm_")


def _combine(norm: pd.DataFrame, weights: dict[str, float]) -> tuple[pd.Series, pd.DataFrame]:
    """Measure-level weighted mean with missing weight redistributed (as tools/analysis/v2.combine),
    plus each measure's contribution."""
    w = pd.Series(weights, dtype=float)
    x = norm.reindex(columns=w.index)
    wt = x.notna().mul(w, axis=1)
    wt = wt.div(wt.sum(axis=1).replace(0, np.nan), axis=0)
    contrib = x.fillna(0) * wt.fillna(0)
    return contrib.sum(axis=1), contrib


def _missing_range(row: pd.DataFrame, measures, known: set, scorer, ref_scores: pd.Series) -> dict | None:
    """How far a case could move if its missing values were known: its position among the study
    cases with every missing measure set to the least (worst case) and the most urgent end (best case).
    Only measures the study cases have values for count; votes, for example, are missing everywhere."""
    miss = [m for m in measures if m in known and pd.isna(row.iloc[0].get(m))]
    if not miss:
        return None
    out = {"measures": [signals.BY_NAME[m].label if m in signals.BY_NAME else m.replace("_", " ") for m in miss]}
    for key, fill in (("worst", 0.0), ("best", 1.0)):
        x = row.copy()
        x[miss] = fill
        out[key] = int((ref_scores > float(scorer(x).iloc[0])).sum()) + 1
    return out


def _positions(score: pd.Series) -> pd.Series:
    """1 = most urgent; equal scores share the best position, missing scores get none."""
    return score.rank(ascending=False, method="min")


def rank_inputs(lines: list[str], view: str = "primary", use_llm: bool = True, model: str = DEFAULT_MODEL) -> dict:
    if view not in signals.VIEWS:
        raise InputError(f"unknown view {view!r}")
    cfg = _cfg()
    items, notes, errors = resolve(lines)
    if not items:
        if not errors and notes:  # every input resolved, but no known advisory affects those versions
            notes.append("Nothing to rank: no known advisory affects the versions checked. "
                         "To check an older version, enter package==version (for example tornado==6.4).")
        return {"results": [], "notes": notes, "errors": errors or ([] if notes else ["Nothing to rank."]), "view": view}
    rows = [measure(v, pkg) for v, pkg in items]
    raw = pd.DataFrame({r["id"]: {m: r["signals"][m][0] for m in r["signals"]} for r in rows}).T
    raw = raw.reindex(columns=[m.name for m in signals.MEASURES]).astype(float)

    ref = reference().copy()
    today = _reference_downloads(_today())
    if today is not None:
        ref["downloads_30d"] = today.reindex(ref.index)
        dl_note = "percentile among the study packages' downloads last month (both measured today)"
    else:
        dl_note = "percentile among the study cases' downloads at disclosure (today's counts were unavailable)"
        notes.append("Downloads: today's counts for the study packages could not be fetched, so inputs are "
                     "compared with downloads at the study cases' disclosure, which overstates reach.")
    allowed = signals.VIEWS[view]
    norm = ruler(raw, ref)
    s, contrib = scoring.score(norm, cfg["weights"], cfg["missing"], allowed)
    ref_s, _ = scoring.score(ruler(ref, ref), cfg["weights"], cfg["missing"], allowed)

    # exploratory LLM orders
    llm_by_id, s_llm, contrib_llm, ref_s_llm, llm_w = {}, None, None, None, None
    if model not in MODELS:
        raise InputError(f"unknown model {model!r}; choose one of {', '.join(MODELS)}")
    label = MODELS[model][3]
    llm_ref = _llm_reference(model)
    if use_llm:
        try:
            llm_by_id = llm_ratings(items, model)
            if len(llm_by_id) < min(len(items), LLM_MAX):
                notes.append(f"{label} rated {len(llm_by_id)} of {min(len(items), LLM_MAX)} advisories; "
                             "the others have no LLM position (a rate limit or an API error).")
            if len(items) > LLM_MAX:
                notes.append(f"Only the first {LLM_MAX} advisories were sent to {label}.")
        except RuntimeError as e:
            notes.append(str(e))
    if llm_by_id and llm_ref is not None:
        llm_w = _llm_module().RANKINGS["ours + llm_exposure"]
        raw_x = raw.join(pd.DataFrame({k: {"llm_priority": r["priority"], "llm_exposure": r["exposure"]}
                                       for k, r in llm_by_id.items()}).T.reindex(raw.index).astype(float))
        ref_x = ref.join(llm_ref)
        norm_x = ruler(raw_x, ref_x)
        s_llm, contrib_llm = _combine(norm_x, llm_w)
        ref_s_llm, _ = _combine(ruler(ref_x, ref_x), llm_w)
    elif llm_by_id:
        notes.append(f"LLM orders unavailable: data/{MODELS[model][2]} ({label}'s ratings of the study cases) "
                     "is missing; run python -m tools.analysis.llm for that model.")
        llm_by_id = {}

    pos = {"frozen": _positions(s), "cvss": _positions(raw["cvss"])}
    if s_llm is not None:
        pos["ours_llm"] = _positions(s_llm)
        pos["llm"] = _positions(pd.Series({k: llm_by_id.get(k, {}).get("priority") for k in raw.index}, dtype=float))

    def groups_of(c: pd.Series, measures) -> dict[str, float]:
        g: dict[str, float] = {}
        for m in measures:
            key = signals.BY_NAME[m].group if m in signals.BY_NAME else m
            g[key] = g.get(key, 0) + float(c.get(m, 0.0))
        return {k: round(x, 4) for k, x in g.items()}

    known = {m for m in ref.columns if ref[m].notna().any()}
    by_id = {r["id"]: r for r in rows}
    results = []
    for cid in scoring.rank(s):
        r = by_id[cid]
        lr = llm_by_id.get(cid)
        sig = [{"measure": m, "label": signals.BY_NAME[m].label.replace(" before disclosure", "").replace(" (30 days)", ""),
                "group": signals.BY_NAME[m].group, "direction": signals.direction_text(signals.BY_NAME[m]),
                "raw": r["signals"][m][0],
                "note": r["signals"][m][1] + (f"; {dl_note}" if m == "downloads_30d" else ""),
                "percentile": None if pd.isna(norm.loc[cid, m]) else round(float(norm.loc[cid, m]), 3),
                "used": m in allowed}
               for m in [x.name for x in signals.MEASURES]]
        r.update({
            "positions": {k: (None if pd.isna(p[cid]) else int(p[cid])) for k, p in pos.items()},
            "scores": {"frozen": round(float(s[cid]), 3),
                       **({"ours_llm": round(float(s_llm[cid]), 3)} if s_llm is not None else {})},
            "groups": {"frozen": groups_of(contrib.loc[cid], allowed),
                       **({"ours_llm": groups_of(contrib_llm.loc[cid], llm_w)} if s_llm is not None else {})},
            "reference": {"frozen": int((ref_s > s[cid]).sum()) + 1,
                          **({"ours_llm": int((ref_s_llm > s_llm[cid]).sum()) + 1} if s_llm is not None else {})},
            "reference_size": int(ref_s.notna().sum()),
            "missing_range": {
                "frozen": _missing_range(norm.loc[[cid]], allowed, known,
                                         lambda x: scoring.score(x, cfg["weights"], cfg["missing"], allowed)[0], ref_s),
                **({"ours_llm": _missing_range(norm_x.loc[[cid]], llm_w, known | {"llm_exposure"},
                                               lambda x: _combine(x, llm_w)[0], ref_s_llm)} if s_llm is not None else {})},
            "llm": None if lr is None else {k: lr.get(k) for k in
                                            ("priority", "impact", "exploitability", "exposure", "confidence",
                                             "recognized", "notes")},
            "signals": sig,
        })
        results.append(r)
    orders = (["ours_llm", "llm"] if s_llm is not None else []) + ["cvss", "frozen"]
    return {"results": results, "notes": notes, "errors": errors, "view": view, "orders": orders,
            "default_order": orders[0], "weights": cfg["weights"], "model": model if s_llm is not None else None,
            "model_label": label if s_llm is not None else None,
            "group_labels": {**signals.GROUPS, "llm_exposure": "LLM exposure"}}
