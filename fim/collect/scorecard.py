"""OpenSSF Scorecard: mean of selected check scores. The public API returns the latest snapshot,
so this feature is always flagged as not measured as of disclosure."""

from __future__ import annotations

import pandas as pd

from fim import http

API = "https://api.securityscorecards.dev/projects/github.com"


def checks(repo_url: str) -> dict | None:
    owner_repo = repo_url.rstrip("/").split("github.com/")[-1]
    return http.get_json("scorecard", f"{API}/{owner_repo}")


def mean_score(repo_url: str, selected: list[str]) -> tuple[float | None, pd.Timestamp | None]:
    """Mean of the selected checks, skipping inconclusive ones (score -1)."""
    data = checks(repo_url)
    if not data:
        return None, None
    scores = [c["score"] for c in data.get("checks", []) if c["name"] in selected and c.get("score", -1) >= 0]
    when = pd.Timestamp(data["date"], tz="UTC") if data.get("date") else None
    return (sum(scores) / len(scores) if scores else None), when
