"""Look up advisories, package descriptions and weakness (CWE) names. Results are cached under data/raw/."""

from __future__ import annotations

import csv
import io
import zipfile
from functools import lru_cache

import requests

from fim import paths
from fim.collect import osv, pypi

CWE_CSV = "https://cwe.mitre.org/data/csv/1000.csv.zip"


def advisory(osv_id: str) -> dict:
    """Title, Markdown details, CWE IDs and references of one OSV record."""
    v = osv.vuln(osv_id) or {}
    return {
        "summary": v.get("summary", ""),
        "details": v.get("details", ""),
        "cwes": (v.get("database_specific") or {}).get("cwe_ids", []),
        "refs": [{"type": r.get("type", ""), "url": r.get("url", "")} for r in v.get("references", [])],
    }


def package_description(package: str) -> str:
    """The one-line summary the package gives itself on PyPI."""
    return ((pypi.project(package) or {}).get("info") or {}).get("summary") or ""


def fixed_on_pypi(package: str, versions: str) -> bool:
    """False when any listed fixed version ("1.45.1, 2.8.0") is not a PyPI release, which usually means
    the advisory belongs to another distribution (a C library, a server app) with the same name."""
    proj = pypi.project(package) or {}
    if not proj:
        return True
    releases = proj.get("releases", {})
    return all(v in releases for v in (s.strip() for s in str(versions).split(",")) if v)


@lru_cache(maxsize=1)
def cwe_names() -> dict[str, str]:
    """{"CWE-79": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')", ...}"""
    dest = paths.raw() / "cwe" / "1000.csv.zip"
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        resp = requests.get(CWE_CSV, timeout=60, headers={"User-Agent": "fim-research-pipeline/0.1"})
        resp.raise_for_status()
        dest.write_bytes(resp.content)
    with zipfile.ZipFile(dest) as z:
        rows = csv.DictReader(io.TextIOWrapper(z.open(z.namelist()[0]), encoding="utf-8"))
        return {f"CWE-{r['CWE-ID']}": r["Name"] for r in rows}


def cwe_list(ids: list[str]) -> list[dict]:
    try:
        names = cwe_names()
    except Exception:  # offline: IDs alone still work
        names = {}
    return [{"id": i, "name": names.get(i, "")} for i in ids]
