"""Tests for the post-hoc bug-level measures."""

import pandas as pd
import pytest

from tools.analysis import v2


def vec(s, kind="CVSS_V3"):
    return {"severity": [{"type": kind, "score": s}]}


def test_exploitability_matches_cvss3_subscore():
    assert v2.exploitability(vec("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")) == pytest.approx(3.887, abs=1e-3)
    assert v2.exploitability(vec("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:N/A:N")) < 0.5
    # scope change raises the privilege weight
    lo = v2.exploitability(vec("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"))
    hi = v2.exploitability(vec("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N"))
    assert hi > lo
    assert v2.exploitability({"severity": []}) is None


def test_v4_attack_requirements_count_as_high_complexity():
    easy = v2.exploitability(vec("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "CVSS_V4"))
    hard = v2.exploitability(vec("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "CVSS_V4"))
    assert easy == pytest.approx(3.887, abs=1e-3) and hard < easy


def test_cwe_class_takes_the_worst_tier_and_ignores_unknown():
    assert v2.cwe_class({"database_specific": {"cwe_ids": ["CWE-400", "CWE-502"]}}) == 4
    assert v2.cwe_class({"database_specific": {"cwe_ids": ["CWE-99999"]}}) is None
    assert not set().union(*v2.CWE_TIER.values()) ^ set(v2.TIER_OF)  # no CWE in two tiers


def test_combine_redistributes_missing_weight():
    norm = pd.DataFrame({"a": [1.0, 0.0], "b": [None, 1.0]}, index=["x", "y"])
    s = v2.combine(norm, {"a": 1, "b": 1})
    assert s["x"] == 1.0 and s["y"] == 0.5
