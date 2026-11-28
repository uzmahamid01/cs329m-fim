"""Tests for the reviewer packets: redaction, fix links, and filing returned ratings."""

import pandas as pd
import pytest

from tools.packets import build, collect
from tools.packets.redact import MARK, fix_links, redact


@pytest.mark.parametrize("text", [
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "This has a CVSS v3.1 base score: 9.8 (Critical).",
    "CVSS score of 7.5",
    "CVSSv3 7.5/10",
    "Severity: High",
    "severity - critical",
    "This is a high severity issue.",
    "It was rated as critical by the vendor.",
    "Score 9.8 (Critical)",
    "Vector AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
])
def test_redact_removes_severity_statements(text):
    out, n = redact(text)
    assert n >= 1 and MARK in out
    for word in ("9.8", "7.5", "Critical", "critical", "High", "high severity", "AV:N"):
        if word in text:
            assert word not in out


def test_redact_keeps_technical_content():
    text = "An attacker can send a crafted request that triggers high memory use and a crash.\n\n```python\nx = 1\n```"
    out, n = redact(text)
    assert n == 0 and out == text


def test_redact_removes_advisory_ids_and_loud_links():
    text = ("Related to CVE-2023-28859 and GHSA-8fww-64cx-x8p5. See [the writeup]"
            "(https://blog.example.com/are-you-at-risk-from-this-critical-bug/) and https://x.io/?cvss=9.8 .")
    out, n = redact(text)
    assert "CVE-2023" not in out and "GHSA-8fww" not in out and "critical" not in out and "cvss" not in out
    assert "the writeup" in out and n == 4


def test_redact_drops_score_only_section():
    text = "### Impact\nRemote code execution.\n\n### Severity\nCritical\n\n### Patches\nFixed in 2.0."
    out, _ = redact(text)
    assert "Critical" not in out and "Remote code execution." in out and "Fixed in 2.0." in out


def test_fix_links_keep_fixes_and_drop_score_sites():
    refs = [
        {"type": "FIX", "url": "https://github.com/o/p/commit/abc123"},
        {"type": "WEB", "url": "https://github.com/o/p/pull/42#issuecomment-1"},
        {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1"},
        {"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-xxxx"},
        {"type": "FIX", "url": "https://github.com/o/p/security/advisories/GHSA-xxxx"},
        {"type": "PACKAGE", "url": "https://pypi.org/project/p"},
        {"type": "FIX", "url": "https://github.com/o/p/commit/abc123"},
    ]
    assert fix_links(refs) == ["https://github.com/o/p/commit/abc123", "https://github.com/o/p/pull/42"]


def test_codes_are_unique_unambiguous_and_stable():
    ids = [f"C{i:03d}" for i in range(1, 61)]
    a, b = build.codes(ids, 329), build.codes(list(reversed(ids)), 329)
    assert a == b and len(set(a.values())) == 60
    assert not any(ch in "01IOL" for c in a.values() for ch in c)


def test_reviewer_order_differs_between_reviewers():
    items = list(range(40))
    assert build.reviewer_order(items, "R1", "full") != build.reviewer_order(items, "R2", "full")
    assert sorted(build.reviewer_order(items, "R1", "full")) == items


@pytest.fixture
def labels_root(tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_ROOT", str(tmp_path))
    key = pd.DataFrame({"code": ["AAAA", "BBBB", "CCCC"], "case_id": ["C001", "C002", "C003"],
                        "split": ["dev", "heldout", "heldout"]})
    return tmp_path, key


def _sheet(path, reviewer, rows):
    df = pd.DataFrame(rows, columns=build.RATING_COLUMNS)
    df["reviewer"] = reviewer
    df.to_csv(path, index=False)
    return str(path)


def test_collect_routes_dev_and_sealed(labels_root):
    root, key = labels_root
    f = _sheet(root / "r1.csv", "R1", [
        {"code": "AAAA", "priority": 4, "impact": 5, "exploitability": 3, "exposure": 4, "confidence": 2, "notes": "x"},
        {"code": "BBBB", "priority": 2, "impact": 2, "exploitability": 2, "exposure": 1, "confidence": 3},
        {"code": "CCCC"},  # left blank: skipped
    ])
    rows = collect.read_sheets([f], key)
    assert set(rows.case_id) == {"C001", "C002"}
    dev, held = rows[rows.split == "dev"], rows[rows.split == "heldout"]
    collect.merge_into(root / "data/labels/ratings.csv", dev)
    collect.merge_into(root / "data/labels/sealed/ratings.csv", held)
    assert pd.read_csv(root / "data/labels/ratings.csv").case_id.tolist() == ["C001"]
    assert pd.read_csv(root / "data/labels/sealed/ratings.csv").case_id.tolist() == ["C002"]


def test_collect_rejects_bad_values_and_unknown_codes(labels_root):
    root, key = labels_root
    f = _sheet(root / "bad.csv", "R1", [
        {"code": "AAAA", "priority": 7},
        {"code": "ZZZZ", "priority": 3},
        {"code": "BBBB", "impact": 3},
    ])
    with pytest.raises(SystemExit) as e:
        collect.read_sheets([f], key)
    msg = str(e.value)
    assert "priority='7'" in msg and "unknown code ZZZZ" in msg and "BBBB has ratings but no priority" in msg


def test_recollecting_replaces_a_reviewers_rows(labels_root):
    root, key = labels_root
    out = root / "data/labels/ratings.csv"
    first = collect.read_sheets([_sheet(root / "a.csv", "R1", [{"code": "AAAA", "priority": 2}])], key)
    collect.merge_into(out, first)
    other = collect.read_sheets([_sheet(root / "b.csv", "R2", [{"code": "AAAA", "priority": 5}])], key)
    collect.merge_into(out, other)
    again = collect.read_sheets([_sheet(root / "c.csv", "R1", [{"code": "AAAA", "priority": 4}])], key)
    collect.merge_into(out, again)
    df = pd.read_csv(out).set_index("reviewer")
    assert df.loc["R1", "priority"] == 4 and df.loc["R2", "priority"] == 5
