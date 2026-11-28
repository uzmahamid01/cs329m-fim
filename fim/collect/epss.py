"""EPSS: the probability that a CVE is exploited in the next 30 days, from FIRST.

Scores exist only from April 2021. Used only in the post-hoc analyses.
"""

from __future__ import annotations

import pandas as pd

from fim import http

API = "https://api.first.org/data/v1/epss"
START = pd.Timestamp("2021-04-14", tz="UTC")
OFFSETS = (0, 1, 3, 7, 14, 30)


def score_on(cve: str, day: pd.Timestamp) -> float | None:
    url = f"{API}?cve={cve}&date={day:%Y-%m-%d}"

    def fetch():
        r = http._session.get(url, timeout=30)
        if r.status_code == 422:  # "listNoResults": no score that day; cache the miss too
            return {"data": []}
        r.raise_for_status()
        return r.json()
    rows = (http.cached("epss", url, fetch) or {}).get("data") or []
    return float(rows[0]["epss"]) if rows else None


def near_disclosure(cve: str, disclosure: pd.Timestamp) -> tuple[float | None, pd.Timestamp | None]:
    """First EPSS score on or after disclosure, within 30 days. (None, None) before EPSS existed."""
    if not cve or disclosure < START:
        return None, None
    for days in OFFSETS:
        day = disclosure.normalize() + pd.Timedelta(days=days)
        s = score_on(cve, day)
        if s is not None:
            return s, day
    return None, None
