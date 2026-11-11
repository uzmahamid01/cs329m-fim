"""Guardrail: held-out labels stay sealed until weights.yaml is frozen under the `weights-frozen` git tag."""

from __future__ import annotations

import subprocess

from fim import paths

TAG = "weights-frozen"
WEIGHTS = "configs/weights.yaml"


class SealedError(PermissionError):
    pass


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(paths.root()), *args], capture_output=True, text=True)


def is_frozen() -> bool:
    """True when the tag exists and weights.yaml in the working tree matches the tagged version."""
    if _git("rev-parse", "-q", "--verify", f"refs/tags/{TAG}").returncode != 0:
        return False
    return _git("diff", "--quiet", TAG, "--", WEIGHTS).returncode == 0


def require_frozen() -> None:
    if not is_frozen():
        raise SealedError(
            f"Held-out labels are sealed. Commit {WEIGHTS} and tag it `{TAG}` first "
            f"(and do not edit it afterwards). See `fim tune`."
        )
