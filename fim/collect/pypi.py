"""PyPI JSON API: release upload times (for days since last release) and source repo links."""

from __future__ import annotations

import re

import pandas as pd

from fim import http

GITHUB = re.compile(r"https?://github\.com/([\w.-]+)/([\w.-]+)", re.I)


def project(package: str) -> dict | None:
    return http.get_json("pypi", f"https://pypi.org/pypi/{package}/json")


def last_release_before(package: str, before: pd.Timestamp) -> pd.Timestamp | None:
    """Upload time of the most recent release strictly before `before`."""
    data = project(package)
    if not data:
        return None
    times = [
        pd.Timestamp(f["upload_time_iso_8601"])
        for files in data.get("releases", {}).values()
        for f in files
        if f.get("upload_time_iso_8601")
    ]
    earlier = [t for t in times if t < before]
    return max(earlier) if earlier else None


def repo_url(package: str) -> str | None:
    data = project(package)
    if not data:
        return None
    info = data.get("info", {})
    urls = list((info.get("project_urls") or {}).values()) + [info.get("home_page") or ""]
    for u in urls:
        m = GITHUB.match(u or "")
        if m:
            return f"https://github.com/{m.group(1)}/{m.group(2).removesuffix('.git')}"
    return None
