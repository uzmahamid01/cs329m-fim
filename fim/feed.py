"""Write the static ranked page (feed/index.html): each case with its score, each signal's contribution and,
if one exists, its checked evidence summary.
"""

from __future__ import annotations

import html
from pathlib import Path

import pandas as pd

from fim import signals

CSS = """
:root{--bg:#fbfaf7;--fg:#1d1d1b;--muted:#6b6a65;--line:#e4e1d9;--bar:#3b6e8f;--flag:#a8551c;--card:#fff}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--fg:#ecebe6;--muted:#a09e97;--line:#33322f;--bar:#7fb1d1;--flag:#e39a63;--card:#1f1f1d}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
main{max-width:880px;margin:0 auto;padding:32px 16px}h1{font-size:22px;margin:0 0 4px}p.sub{color:var(--muted);margin:0 0 24px}
article{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin-bottom:12px}
header{display:flex;gap:12px;align-items:baseline;flex-wrap:wrap}.rank{font-weight:700;font-size:18px;min-width:2.5em}
.score{margin-left:auto;font-variant-numeric:tabular-nums;font-weight:600}.meta{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;margin-top:10px;font-size:13px}td{padding:3px 6px;border-top:1px solid var(--line);vertical-align:middle}
td.v{font-variant-numeric:tabular-nums;text-align:right;white-space:nowrap}.b{width:30%}.b span{display:block;height:8px;background:var(--bar);border-radius:4px}
.flag{color:var(--flag);font-size:12px}a{color:var(--bar)}
p.sum{margin:10px 0 4px}.chk{font-size:12px;color:var(--muted)}.chk.bad{color:var(--flag)}
"""


def _fmt(x) -> str:
    if pd.isna(x):
        return "—"
    return f"{x:,.0f}" if abs(x) >= 100 or float(x).is_integer() else f"{x:.2f}"


def _summary(s: dict | None) -> str:
    """An LLM evidence summary (tools/summaries/build.py) and the result of checking it against its sources."""
    if not s:
        return ""
    claims = s.get("claims", [])
    ok = sum(c["supported"] for c in claims)
    issues = [html.escape(c["claim"]) + " (" + html.escape(c["why"]) + ")" for c in claims if not c["supported"]]
    issues += [f"the number {html.escape(x)} is not in the evidence" for x in s.get("numbers_not_in_evidence", [])]
    note = (f"Checked against the advisory and the signal values: {ok} of {len(claims)} claims found."
            + ("" if not issues else " Not supported: " + "; ".join(issues) + "."))
    return (f"<p class=sum>{html.escape(s['summary'])}</p>"
            f"<p class='chk{'' if s.get('verified') else ' bad'}'>{note}</p>")


def render(cases: pd.DataFrame, raw: pd.DataFrame, features: pd.DataFrame, scores: pd.Series,
           contrib: pd.DataFrame, order: list[str], title: str, summaries: dict | None = None) -> str:
    """`summaries`, if given, is the contents of data/summaries.json."""
    by_case = (summaries or {}).get("cases", {})
    flags = features.set_index(["case_id", "feature"])
    cases = cases.set_index("case_id")
    items = []
    max_c = max(float(contrib.values.max()), 1e-9)
    for i, cid in enumerate(order, 1):
        c = cases.loc[cid]
        rows = []
        for m in signals.MEASURES:
            note = ""
            if (cid, m.name) in flags.index:
                f = flags.loc[(cid, m.name)]
                if f.missing:
                    note = "missing" + (f" ({html.escape(str(f.note))})" if f.note else "")
                elif not f.exact:
                    note = "not as of disclosure: " + html.escape(str(f.note) or "snapshot")
            elif pd.isna(raw.loc[cid, m.name]):
                note = "missing"
            width = 100 * contrib.loc[cid, m.name] / max_c
            rows.append(
                f"<tr><td>{signals.GROUPS[m.group]}</td><td>{m.label}</td><td class=v>{_fmt(raw.loc[cid, m.name])}</td>"
                f"<td class=b><span style='width:{width:.0f}%'></span></td>"
                f"<td class=v>{contrib.loc[cid, m.name]:.3f}</td><td class=flag>{note}</td></tr>"
            )
        link = f"https://osv.dev/vulnerability/{html.escape(c.osv_id)}"
        items.append(
            f"<article><header><span class=rank>#{i}</span><strong>{html.escape(c.package)}</strong>"
            f"<a href='{link}'>{html.escape(c.osv_id)}</a><span class=meta>{html.escape(c.cve)} · disclosed {c.disclosure_date:%Y-%m-%d} · fixed in {html.escape(c.fixed_version)}</span>"
            f"<span class=score>{scores[cid]:.3f}</span></header>{_summary(by_case.get(cid))}<table>{''.join(rows)}</table></article>"
        )
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>FIM Ranked Feed</title><style>{CSS}</style></head><body><main><h1>{html.escape(title)}</h1>"
            f"<p class=sub>Historical, already-fixed PyPI vulnerabilities, ranked by the combined score. Bars show each measure's contribution."
            + (f" Summaries are written by {html.escape(summaries['model'])} from the evidence shown and checked by code against it;"
               " they explain the ranking and do not change it." if by_case else "") + "</p>"
            f"{''.join(items)}</main></body></html>")


def write(path: Path, page: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(page)
