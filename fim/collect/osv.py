"""OSV: advisories, CVSS severity, disclosure dates and earlier advisories for a package."""

from __future__ import annotations

import io
import json
import re
import zipfile

import pandas as pd
import requests
from cvss import CVSS2, CVSS3, CVSS4

from fim import http, paths

API = "https://api.osv.dev/v1"
PYPI_DUMP = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
GITHUB_REPO = re.compile(r"https?://github\.com/([\w.-]+)/([\w.-]+)", re.I)


def vuln(osv_id: str) -> dict | None:
    return http.get_json("osv", f"{API}/vulns/{osv_id}")


def package_vulns(package: str) -> list[dict]:
    """All OSV records for a PyPI package, following pagination."""
    out, token = [], None
    while True:
        body = {"package": {"name": package, "ecosystem": "PyPI"}}
        if token:
            body["page_token"] = token
        page = http.post_json("osv", f"{API}/query", body) or {}
        out.extend(page.get("vulns", []))
        token = page.get("next_page_token")
        if not token:
            return out


def _ts(value: str | None) -> pd.Timestamp | None:
    return pd.Timestamp(value).tz_convert("UTC") if value else None


def disclosure_date(v: dict) -> pd.Timestamp:
    """Earliest public date we know of: OSV `published` or the NVD publication date."""
    dates = [_ts(v.get("published")), _ts((v.get("database_specific") or {}).get("nvd_published_at"))]
    return min(d for d in dates if d is not None)


def cvss_base(v: dict) -> tuple[float | None, str | None]:
    """CVSS base score from the advisory vector. Prefers v3 (most consistent historically), then v4, then v2."""
    vectors = {s["type"]: s["score"] for s in v.get("severity", []) if "score" in s}
    for kind, cls in (("CVSS_V3", CVSS3), ("CVSS_V4", CVSS4), ("CVSS_V2", CVSS2)):
        if kind in vectors:
            try:
                parsed = cls(vectors[kind])
                score = parsed.base_score if kind != "CVSS_V3" else parsed.scores()[0]
                return float(score), kind
            except Exception:
                continue
    return None, None


def alias_group(v: dict) -> set[str]:
    return {v["id"], *v.get("aliases", [])}


def prior_advisories(package: str, before: pd.Timestamp, exclude: set[str]) -> int:
    """Distinct advisories for `package` disclosed strictly before `before`, deduplicating aliases
    (GHSA, PYSEC and CVE records for the same bug count once)."""
    seen: list[set[str]] = []
    for v in package_vulns(package):
        ids = alias_group(v)
        if ids & exclude:
            continue
        if disclosure_date(v) >= before:
            continue
        if any(ids & g for g in seen):
            for g in seen:
                if ids & g:
                    g |= ids
            continue
        seen.append(set(ids))
    return len(seen)


def fixed_versions(v: dict, package: str) -> list[str]:
    out = []
    for aff in v.get("affected", []):
        if aff.get("package", {}).get("name", "").lower() != package.lower():
            continue
        for r in aff.get("ranges", []):
            out += [e["fixed"] for e in r.get("events", []) if "fixed" in e]
    return out


def github_repo(v: dict) -> str | None:
    """Repo URL from PACKAGE/REPOSITORY references first, then any GitHub reference."""
    refs = v.get("references", [])
    ordered = [r for r in refs if r.get("type") in ("PACKAGE", "REPOSITORY")] + refs
    for r in ordered:
        m = GITHUB_REPO.match(r.get("url", ""))
        if m and m.group(1).lower() not in ("advisories", "pypa"):
            return f"https://github.com/{m.group(1)}/{m.group(2).removesuffix('.git')}"
    return None


def pypi_dump() -> list[dict]:
    """Every PyPI record in OSV, cached as one zip under data/raw/osv/."""
    dest = paths.raw() / "osv" / "PyPI-all.zip"
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        resp = requests.get(PYPI_DUMP, timeout=120)
        resp.raise_for_status()
        dest.write_bytes(resp.content)
    with zipfile.ZipFile(io.BytesIO(dest.read_bytes())) as z:
        return [json.loads(z.read(n)) for n in z.namelist() if n.endswith(".json")]
