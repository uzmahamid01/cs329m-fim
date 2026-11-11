"""Maintainer activity from a local partial clone: commits on the default branch before disclosure.

A blobless bare clone keeps every commit but no file contents, so it is small and avoids API limits.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pandas as pd

from fim import paths


def _clone_dir(repo_url: str) -> Path:
    owner_repo = repo_url.rstrip("/").split("github.com/")[-1].replace("/", "__")
    return paths.raw() / "repos" / f"{owner_repo}.git"


def clone(repo_url: str) -> Path:
    dest = _clone_dir(repo_url)
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "clone", "--quiet", "--bare", "--filter=blob:none", repo_url, str(dest)],
            check=True,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    return dest


def commits_between(repo_url: str, start: pd.Timestamp, end: pd.Timestamp) -> int:
    """Commits reachable from HEAD with committer date in [start, end)."""
    repo = clone(repo_url)
    out = subprocess.run(
        ["git", "--git-dir", str(repo), "rev-list", "--count",
         f"--since={start.isoformat()}", f"--before={end.isoformat()}", "HEAD"],
        check=True, capture_output=True, text=True,
    )
    return int(out.stdout.strip())


def commits_before(repo_url: str, disclosure: pd.Timestamp, days: int = 90) -> int:
    return commits_between(repo_url, disclosure - pd.Timedelta(days=days), disclosure)
