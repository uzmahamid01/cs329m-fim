"""Where the repository's data/ and configs/ folders are. Set FIM_ROOT to use another copy."""

from __future__ import annotations

import os
from pathlib import Path


def root() -> Path:
    return Path(os.environ.get("FIM_ROOT", Path.cwd())).resolve()


def data() -> Path:
    return root() / "data"


def raw() -> Path:
    return data() / "raw"


def labels() -> Path:
    return data() / "labels"


def sealed() -> Path:
    """Held-out ratings and votes live here until the weights-frozen tag exists."""
    return labels() / "sealed"


def configs() -> Path:
    return root() / "configs"
