"""deps.dev: number of dependent packages. Only a current snapshot exists, so it is always flagged."""

from __future__ import annotations

from urllib.parse import quote

import pandas as pd

from fim import http

API = "https://api.deps.dev"


def _name(package: str) -> str:
    return quote(package.lower().replace("_", "-"), safe="")


def default_version(package: str) -> str | None:
    """The package's default (latest stable) version.

    deps.dev counts a version's dependents only when their requirements currently resolve to it,
    so an old pre-disclosure version of an active package shows ~0 dependents. That measures
    staleness, not reach, so we use the default version and flag the value as a current snapshot.
    """
    data = http.get_json("depsdev", f"{API}/v3/systems/pypi/packages/{_name(package)}")
    if not data:
        return None
    versions = data.get("versions", [])
    default = [v for v in versions if v.get("isDefault")]
    chosen = default or versions[-1:]
    return chosen[0]["versionKey"]["version"] if chosen else None


def dependents(package: str, version: str) -> int | None:
    url = f"{API}/v3alpha/systems/pypi/packages/{_name(package)}/versions/{quote(version, safe='')}:dependents"
    data = http.get_json("depsdev", url)
    return None if data is None else int(data.get("dependentCount", 0))
