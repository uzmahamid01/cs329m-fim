"""The rankings the combined score is compared with: each signal alone, and the score with one signal group removed."""

from __future__ import annotations

from fim import signals
from fim.score import has_weight

BASELINES: dict[str, dict[str, float]] = {
    "cvss_only": {"severity": 1.0},
    "reach_only": {"reach": 1.0},  # downloads only in the primary view; downloads + dependents in full
    "votes_only": {"community_votes": 1.0},  # full view only: votes are not historical
}


def baselines(allowed: list[str] | None = None) -> dict[str, dict[str, float]]:
    """The single-signal baselines that have at least one measure in the view."""
    return {k: w for k, w in BASELINES.items() if has_weight(w, allowed)}


def ablations(weights: dict[str, float], allowed: list[str] | None = None) -> dict[str, dict[str, float]]:
    """The frozen weights with each signal group removed in turn (weights renormalize).
    Groups with no measures in the view are skipped, since removing them changes nothing."""
    out = {}
    for g in signals.GROUPS:
        if weights.get(g, 0) > 0 and has_weight({g: 1}, allowed):
            rest = {k: v for k, v in weights.items() if k != g and v > 0}
            if rest and has_weight(rest, allowed):
                out[f"without_{g}"] = rest
    return out
