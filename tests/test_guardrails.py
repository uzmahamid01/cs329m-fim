"""Tests for the rules that protect the result: no post-disclosure data, sealed labels, project-disjoint splits."""

import subprocess

import pandas as pd
import pytest

from fim import candidates, cases, features, guard, labels


def case_frame(**over):
    df = pd.DataFrame({
        "case_id": ["C1", "C2"], "osv_id": ["GHSA-1", "GHSA-2"], "cve": ["", ""], "package": ["p", "q"],
        "repo_url": ["https://github.com/o/p", "https://github.com/o/q"],
        "disclosure_date": ["2021-01-01T00:00:00Z", "2022-01-01T00:00:00Z"], "affected": ["", ""],
        "fixed_version": ["1", "1"], "project": ["o/p", "o/q"], "split": ["dev", "heldout"],
    })
    for k, v in over.items():
        df[k] = v
    return df


def test_project_in_both_splits_rejected():
    with pytest.raises(cases.CaseListError, match="both splits"):
        cases.validate(case_frame(project=["o/p", "o/p"]))


def test_post_disclosure_exact_feature_fails():
    cs = case_frame()
    cs["disclosure_date"] = pd.to_datetime(cs.disclosure_date, utc=True)
    feats = pd.DataFrame({
        "case_id": ["C1", "C1"], "feature": ["commits_90d", "dependents"],
        "as_of": pd.to_datetime(["2021-06-01", "2026-11-01"], utc=True),
        "exact": [True, False], "raw": [1.0, 2.0],
    })
    with pytest.raises(features.AsOfViolation, match="commits_90d"):
        features.check_as_of(feats, cs)
    # A flagged snapshot (exact=False) after disclosure is allowed.
    features.check_as_of(feats.iloc[[1]], cs)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_ROOT", str(tmp_path))
    run = lambda *a: subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True)
    run("init", "-q")
    run("config", "user.email", "t@t")
    run("config", "user.name", "t")
    (tmp_path / "configs").mkdir()
    (tmp_path / "configs" / "weights.yaml").write_text("weights: {severity: 1}\n")
    sealed = tmp_path / "data" / "labels" / "sealed"
    sealed.mkdir(parents=True)
    (sealed / "votes.csv").write_text("case_id,voter,vote,explanation\nC2,v1,1,x\n")
    run("add", "configs")
    run("commit", "-qm", "w")
    return tmp_path, run


def test_heldout_labels_sealed_until_tag(repo):
    root, run = repo
    with pytest.raises(guard.SealedError):
        labels.net_votes("heldout")
    run("tag", guard.TAG)
    assert labels.net_votes("heldout")["C2"] == 1
    (root / "configs" / "weights.yaml").write_text("weights: {severity: 2}\n")  # edited after freeze
    with pytest.raises(guard.SealedError):
        labels.net_votes("heldout")


def test_select_splits_by_project_and_caps_per_project():
    cand = pd.DataFrame({
        "osv_id": [f"G{i}" for i in range(60)], "cve": "", "package": [f"p{i % 30}" for i in range(60)],
        "repo_url": "", "disclosure_date": "2020-01-01", "affected": "", "fixed_version": "1",
        "project": [f"o/p{i % 30}" for i in range(60)],
    })
    out = candidates.select(cand, n=40, per_project=2)
    assert len(out) == 40 and out.project.value_counts().max() <= 2
    assert out.project.nunique() >= 20
    cases.validate(out)  # no project in both splits
    assert 0.2 < (out.split == "dev").mean() < 0.5
