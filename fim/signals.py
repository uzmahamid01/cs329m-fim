"""The single source of truth for every signal and measure.

Signal names are nouns (Prof. Goju's feedback): a signal names *what* is measured,
and its effect on priority lives separately in `direction`. Values within each
measure are then rank-ordered (or log/min-max scaled) before being combined.
"""

from __future__ import annotations

from dataclasses import dataclass

HIGHER = +1  # a higher raw value raises priority
LOWER = -1  # a lower raw value raises priority


@dataclass(frozen=True)
class Measure:
    name: str  # feature column name
    group: str  # signal group this measure belongs to
    label: str  # human-readable noun, shown in the feed
    unit: str
    direction: int  # HIGHER or LOWER
    is_count: bool  # log-scaled under the "minmax" normalization
    source: str
    historical: bool  # can be measured exactly as of the disclosure date


# Signal groups, in display order. Weights are set per group and split equally
# across the group's available measures (fewer knobs, less overfitting).
GROUPS: dict[str, str] = {
    "severity": "Severity",
    "reach": "Downloads / dependents",
    "maintainer_activity": "Maintainer activity",
    "security_practices": "Security practices",
    "vulnerability_history": "Vulnerability history",
    "community_votes": "Community votes",
}

MEASURES: list[Measure] = [
    Measure("cvss", "severity", "CVSS base score", "0-10", HIGHER, False, "OSV / GHSA", True),
    Measure("downloads_30d", "reach", "Downloads (30 days before disclosure)", "downloads", HIGHER, True, "PyPI BigQuery", True),
    Measure("dependents", "reach", "Dependent packages", "packages", HIGHER, True, "deps.dev (current snapshot)", False),
    Measure("commits_90d", "maintainer_activity", "Commits (90 days before disclosure)", "commits", LOWER, True, "git log", True),
    Measure("days_since_release", "maintainer_activity", "Days since last release", "days", HIGHER, True, "PyPI JSON", True),
    Measure("scorecard", "security_practices", "Scorecard checks (mean)", "0-10", LOWER, False, "OpenSSF Scorecard (nearest snapshot)", False),
    Measure("prior_advisories", "vulnerability_history", "Earlier advisories", "advisories", HIGHER, True, "OSV", True),
    Measure("net_votes", "community_votes", "Net votes", "votes", HIGHER, False, "Vote form", False),
]

BY_NAME: dict[str, Measure] = {m.name: m for m in MEASURES}

# Two views of the score, reported as separate experiments.
#   primary  only measures that can be taken exactly as of disclosure (leakage-safe headline result)
#   full     adds snapshot measures (dependents, Scorecard) and community votes, which carry hindsight
VIEWS: dict[str, list[str]] = {
    "primary": [m.name for m in MEASURES if m.historical],
    "full": [m.name for m in MEASURES],
}


def measures_in(group: str) -> list[Measure]:
    return [m for m in MEASURES if m.group == group]


def direction_text(m: Measure) -> str:
    return "higher raises priority" if m.direction == HIGHER else "lower raises priority"
