"""The `fim` command, with one subcommand per pipeline step. `fim --help` lists them."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd
import yaml

from fim import baselines, cases as caselist, evaluate, features, feed, guard, labels, paths, signals, stability
from fim import score as scoring


def _yaml(name: str):
    return yaml.safe_load((paths.configs() / name).read_text())


def _cases(args) -> pd.DataFrame:
    return caselist.load(Path(args.cases) if args.cases else None)


def _features() -> pd.DataFrame:
    path = paths.data() / "features.parquet"
    if not path.exists():
        sys.exit("data/features.parquet not found; run `fim features` first")
    return pd.read_parquet(path)


def _raw(feats: pd.DataFrame, cases: pd.DataFrame, split: str, votes: bool = True) -> pd.DataFrame:
    """Raw matrix for one split. Votes are only read when needed: the primary view never touches
    held-out votes, so it does not open sealed files."""
    ids = cases.loc[cases.split == split, "case_id"]
    return features.wide(feats[feats.case_id.isin(ids)], labels.net_votes(split) if votes else None)


def _combined(raw: pd.DataFrame, cfg: dict, view: str = "primary") -> tuple[pd.Series, pd.DataFrame]:
    norm = scoring.normalize(raw, cfg.get("normalization", "rank"))
    return scoring.score(norm, cfg["weights"], cfg.get("missing", "redistribute"), signals.VIEWS[view])


def cmd_candidates(args):
    from fim import candidates

    df = candidates.candidates()
    out = paths.data() / "candidates.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out, index=False)
    print(f"{len(df)} candidate advisories across {df.project.nunique()} projects -> {out}")


def cmd_select(args):
    from fim import candidates

    cand = pd.read_csv(paths.data() / "candidates.csv", dtype=str)
    checks = _yaml("settings.yaml")["scorecard_checks"]
    keep = lambda r: candidates.existed_at_disclosure(r) and candidates.has_scorecard(r, checks)
    cases = candidates.select(cand, n=args.n, per_project=args.per_project, seed=args.seed, keep=keep)
    out = paths.data() / args.out
    cases[caselist.COLUMNS + ["cvss", "summary"]].to_csv(out, index=False)
    print(cases.groupby("split").agg(cases=("case_id", "size"), projects=("project", "nunique")))
    print(f"-> {out}")


def cmd_stratify(args):
    """Turn a collected pool into the final draft: high-conflict cases plus a representative remainder."""
    from fim import candidates

    pool = pd.read_csv(paths.data() / args.pool, dtype=str)
    feats = _features()
    missing_ids = set(pool.case_id) - set(feats.case_id)
    if missing_ids:
        sys.exit(f"features.parquet does not cover the pool; run `fim --cases data/{args.pool} features` first")
    raw = features.wide(feats[feats.case_id.isin(pool.case_id)])[signals.VIEWS["primary"]]
    conflict = candidates.conflict_scores(scoring.normalize(raw, "rank"))
    pool.assign(conflict=pool.case_id.map(conflict)).to_csv(paths.data() / args.pool, index=False)  # replacement suggestions in tools/review
    cases = candidates.stratify(pool, conflict, n=args.n, n_conflict=args.conflict, per_project=args.per_project)
    out = paths.data() / "cases.draft.csv"
    cases[caselist.COLUMNS + ["stratum", "conflict", "cvss", "summary"]].to_csv(out, index=False)
    print(cases.pivot_table(index="split", columns="stratum", values="case_id", aggfunc="size", fill_value=0))
    print(f"{cases.project.nunique()} projects -> {out}\n"
          f"Rerun `fim --cases data/cases.draft.csv features`, review by hand, then copy to data/cases.csv.")


def cmd_versions(args):
    """Rewrite affected ranges and fixed versions in case files from the advisories (all branches)."""
    from fim import candidates

    for f in args.files:
        path = Path(f)
        df = pd.read_csv(path, dtype=str).fillna("")
        df, changed = candidates.refresh_versions(df)
        df.to_csv(path, index=False)
        print(f"{path}: {changed} of {len(df)} rows updated")


def cmd_features(args):
    cases = _cases(args)
    settings = _yaml("settings.yaml")
    df = features.build(cases, settings["scorecard_checks"])
    out = paths.data() / "features.parquet"
    df.to_parquet(out, index=False)
    miss = df.groupby("feature")["missing"].sum().astype(int)
    print(f"{len(cases)} cases x {df.feature.nunique()} measures -> {out}\nmissing per measure:\n{miss.to_string()}")


def _evaluate_split(split: str, cfg: dict, view: str, args) -> pd.DataFrame:
    settings = _yaml("settings.yaml")
    cases, feats = _cases(args), _features()
    allowed = signals.VIEWS[view]
    raw = _raw(feats, cases, split, votes=view == "full")
    rel = labels.relevance(labels.ratings(split))
    if rel.empty:
        sys.exit(f"no {split} ratings found")
    norm = scoring.normalize(raw, cfg.get("normalization", "rank"))
    missing = cfg.get("missing", "redistribute")
    rankings = {"combined": scoring.score(norm, cfg["weights"], missing, allowed)[0]}
    for name, w in {**baselines.baselines(allowed), **baselines.ablations(cfg["weights"], allowed)}.items():
        rankings[name] = scoring.score(norm, w, missing, allowed)[0]
    return evaluate.compare(rankings, rel, threshold=settings["high_priority_threshold"], k=settings["k"],
                            n_boot=settings["bootstrap_samples"])


def cmd_tune(args):
    """Pick the best candidate setting by nDCG@k on development cases, and write weights.yaml."""
    if guard.is_frozen():
        sys.exit("weights are already frozen; tuning again would break the held-out guardrail")
    settings = _yaml("settings.yaml")
    cases, feats = _cases(args), _features()
    raw = _raw(feats, cases, "dev", votes=False)
    rel = labels.relevance(labels.ratings("dev"))
    if rel.empty:
        sys.exit("no dev ratings in data/labels/ratings.csv")
    rows = []
    for cand in _yaml("weight_candidates.yaml"):  # tuned on the primary (leakage-safe) view
        cand.setdefault("missing", "redistribute")
        s, _ = _combined(raw, cand, "primary")
        order = scoring.rank(s.reindex(rel.index))
        rows.append((evaluate.ndcg_at_k(order, rel, settings["k"]), cand))
    for ndcg, cand in sorted(rows, key=lambda r: -r[0]):
        print(f"  {cand['name']:<24} nDCG@{settings['k']} = {ndcg:.3f}")
    # Ties go to the earliest candidate in the file, so equal weights win unless something beats them.
    best_ndcg = max(r[0] for r in rows)
    best = next(c for n, c in rows if n == best_ndcg)
    body = {k: best[k] for k in ("normalization", "missing", "weights")}
    body["stability"] = _yaml("weights.yaml").get("stability", DEFAULT_STABILITY)
    header = (f"# Chosen by `fim tune` on development cases: {best['name']}.\n"
              f"# Freeze: git add configs/weights.yaml && git commit -m 'Freeze weights' && git tag {guard.TAG}\n")
    (paths.configs() / "weights.yaml").write_text(header + yaml.safe_dump(body, sort_keys=False))
    print(f"best: {best['name']} -> configs/weights.yaml (commit and tag `{guard.TAG}` to freeze)")


def cmd_evaluate(args):
    cfg = _yaml("weights.yaml")
    if args.split == "heldout":
        guard.require_frozen()
    fmt = lambda x: f"{x:.3f}"
    for view in ("primary", "full"):
        table = _evaluate_split(args.split, cfg, view, args)
        title = "PRIMARY (leakage-safe: measured as of disclosure)" if view == "primary" else \
            "FULL (adds snapshot dependents/Scorecard and community votes; carries hindsight)"
        print(f"\n== {title} ==\n" + table.to_string(index=False, float_format=fmt))
        out = paths.data() / f"results_{args.split}_{view}.csv"
        table.to_csv(out, index=False)
        print(f"-> {out}")
    ratings = labels.ratings(args.split)
    print(f"\nreviewer agreement (quadratic weighted kappa): {evaluate.reviewer_agreement(ratings):.3f}")


DEFAULT_STABILITY = {"perturbation": 0.25, "samples": 1000, "unstable_band": [0.2, 0.8], "seed": 0}


def cmd_stability(args):
    cfg = _yaml("weights.yaml")
    st = {**DEFAULT_STABILITY, **cfg.get("stability", {})}
    k = _yaml("settings.yaml")["k"]
    cases, feats = _cases(args), _features()
    if args.view == "full" and args.split == "heldout":
        guard.require_frozen()  # full view reads held-out votes
    raw = _raw(feats, cases, args.split, votes=args.view == "full")
    norm = scoring.normalize(raw, cfg.get("normalization", "rank"))
    table = stability.analyze(norm, cfg["weights"], missing=cfg.get("missing", "redistribute"),
                              allowed=signals.VIEWS[args.view], r=st["perturbation"], samples=st["samples"],
                              k=k, unstable_band=tuple(st["unstable_band"]), seed=st["seed"])
    table = table.join(cases.set_index("case_id")[["package", "osv_id"]])
    print(table.to_string(float_format=lambda x: f"{x:.2f}"))
    print(f"\nweights perturbed by ±{st['perturbation']:.0%}, {st['samples']} runs: {stability.summary(table, k)}")
    out = paths.data() / f"stability_{args.split}_{args.view}.csv"
    table.to_csv(out)
    print(f"-> {out}")


def cmd_feed(args):
    cfg = _yaml("weights.yaml")
    cases, feats = _cases(args), _features()
    votes = None
    if args.view == "full":
        splits = ["dev", "heldout"] if guard.is_frozen() else ["dev"]
        votes = pd.concat([labels.net_votes(s) for s in splits])
    raw = features.wide(feats, votes)
    s, contrib = _combined(raw, cfg, args.view)
    title = "FIM Ranked Feed" + (" (leakage-safe signals)" if args.view == "primary" else " (all signals)")
    sfile = paths.data() / "summaries.json"  # optional LLM evidence summaries (python -m tools.summaries.build)
    summaries = json.loads(sfile.read_text()) if sfile.exists() else None
    if summaries and summaries.get("view") != args.view:
        summaries = None  # written for the other view's ranking
    page = feed.render(cases, raw, feats, s, contrib, scoring.rank(s), title, summaries)
    out = paths.root() / "feed" / "index.html"
    feed.write(out, page)
    sealed = " (held-out votes sealed, shown as missing)" if args.view == "full" and not guard.is_frozen() else ""
    print(f"{len(s)} ranked cases, {args.view} view -> {out}{sealed}")


def cmd_demo(args):
    from fim.demo import server

    server.serve(args.port, open_browser=not args.no_browser)


def cmd_run(args):
    cmd_features(args)
    cmd_feed(args)


def main(argv=None):
    p = argparse.ArgumentParser(prog="fim", description=__doc__)
    p.add_argument("--cases", help="path to the case list (default data/cases.csv)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("candidates", help="pull candidate PyPI advisories from OSV").set_defaults(fn=cmd_candidates)
    s = sub.add_parser("select", help="draw a draft case list split by project")
    s.add_argument("--n", type=int, default=40)
    s.add_argument("--per-project", type=int, default=2)
    s.add_argument("--seed", type=int, default=329)
    s.add_argument("--out", default="cases.draft.csv", help="file name under data/")
    s.set_defaults(fn=cmd_select)
    t = sub.add_parser("stratify", help="pick conflict + representative cases from a collected pool")
    t.add_argument("--pool", default="pool.csv", help="file name under data/")
    t.add_argument("--n", type=int, default=40)
    t.add_argument("--conflict", type=int, default=12, help="number of high-conflict cases")
    t.add_argument("--per-project", type=int, default=2)
    t.set_defaults(fn=cmd_stratify)
    vs = sub.add_parser("versions", help="rewrite affected ranges and fixed versions in case files from OSV")
    vs.add_argument("files", nargs="+")
    vs.set_defaults(fn=cmd_versions)
    sub.add_parser("features", help="collect every signal into data/features.parquet").set_defaults(fn=cmd_features)
    sub.add_parser("tune", help="choose weights on development cases").set_defaults(fn=cmd_tune)
    e = sub.add_parser("evaluate", help="compare combined score vs baselines and ablations (both views)")
    e.add_argument("--split", choices=["dev", "heldout"], default="dev")
    e.set_defaults(fn=cmd_evaluate)
    b = sub.add_parser("stability", help="how often each case stays in the top k under weight changes")
    b.add_argument("--split", choices=["dev", "heldout"], default="dev")
    b.add_argument("--view", choices=list(signals.VIEWS), default="primary")
    b.set_defaults(fn=cmd_stability)
    f = sub.add_parser("feed", help="write the static ranked feed to feed/index.html")
    f.add_argument("--view", choices=list(signals.VIEWS), default="primary")
    f.set_defaults(fn=cmd_feed)
    r = sub.add_parser("run", help="features + feed in one command")
    r.add_argument("--view", choices=list(signals.VIEWS), default="primary")
    r.set_defaults(fn=cmd_run)
    d = sub.add_parser("demo", help="local web page: rank your own advisories or packages with the frozen score")
    d.add_argument("--port", type=int, default=8330)
    d.add_argument("--no-browser", action="store_true")
    d.set_defaults(fn=cmd_demo)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
