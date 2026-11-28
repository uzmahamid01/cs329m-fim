"""Web requests with an on-disk cache: every response is saved under data/raw/ and reused on later runs."""

from __future__ import annotations

import functools
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import requests

from fim import paths

_session = requests.Session()
_session.headers["User-Agent"] = "fim-research-pipeline/0.1"


def _cache_path(namespace: str, key: str) -> Path:
    digest = hashlib.sha256(key.encode()).hexdigest()[:24]
    return paths.raw() / namespace / f"{digest}.json"


def cached(namespace: str, key: str, fetch) -> Any:
    """Return the cached JSON for `key`, calling `fetch()` and caching it on a miss."""
    path = _cache_path(namespace, key)
    if path.exists():
        return json.loads(path.read_text())["body"]
    body = fetch()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"key": key, "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "body": body}))
    return body


def _request(method: str, url: str, *, json_body=None, headers=None, retries: int = 3) -> Any:
    for attempt in range(retries):
        resp = _session.request(method, url, json=json_body, headers=headers, timeout=30)
        if resp.status_code == 404:
            return None
        if resp.status_code in (429, 500, 502, 503, 504) and attempt < retries - 1:
            time.sleep(2**attempt)
            continue
        resp.raise_for_status()
        return resp.json()
    return None


def get_json(namespace: str, url: str, headers: dict | None = None) -> Any:
    return cached(namespace, url, lambda: _request("GET", url, headers=headers))


def post_json(namespace: str, url: str, body: dict) -> Any:
    key = url + "|" + json.dumps(body, sort_keys=True)
    return cached(namespace, key, lambda: _request("POST", url, json_body=body))


@functools.lru_cache(maxsize=1)
def _gh_cli_token() -> str | None:
    """A logged-in GitHub CLI's token, read at runtime (never printed or cached to disk)."""
    try:
        out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=10)
        return out.stdout.strip() or None if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def github_headers() -> dict:
    token = os.environ.get("GITHUB_TOKEN") or _gh_cli_token()
    return {"Authorization": f"Bearer {token}"} if token else {}
