"""PyPI downloads in the 30 days before disclosure, from the public BigQuery dataset.

Needs `pip install -e .[bigquery]`, `gcloud auth application-default login` and FIM_BQ_PROJECT.
Without BigQuery, put counts in data/labels/downloads_manual.csv (columns: case_id, downloads_30d).
"""

from __future__ import annotations

import os

import pandas as pd

from fim import http, paths

QUERY = """
SELECT COUNT(*) AS n
FROM `bigquery-public-data.pypi.file_downloads`
WHERE file.project = @package
  AND timestamp >= TIMESTAMP(@start) AND timestamp < TIMESTAMP(@end)
"""


def _manual(case_id: str) -> int | None:
    path = paths.labels() / "downloads_manual.csv"
    if not path.exists():
        return None
    df = pd.read_csv(path, dtype={"case_id": str})
    row = df[df.case_id == case_id]
    return None if row.empty else int(row.iloc[0]["downloads_30d"])


def downloads_before(case_id: str, package: str, disclosure: pd.Timestamp, days: int = 30) -> int | None:
    manual = _manual(case_id)
    if manual is not None:
        return manual
    project = os.environ.get("FIM_BQ_PROJECT")
    if not project:
        return None
    start = (disclosure - pd.Timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    end = disclosure.strftime("%Y-%m-%d %H:%M:%S")
    pkg = package.lower().replace("_", "-")

    def run() -> int:
        from google.cloud import bigquery

        client = bigquery.Client(project=project)
        cfg = bigquery.QueryJobConfig(query_parameters=[
            bigquery.ScalarQueryParameter("package", "STRING", pkg),
            bigquery.ScalarQueryParameter("start", "STRING", start),
            bigquery.ScalarQueryParameter("end", "STRING", end),
        ])
        return int(next(iter(client.query(QUERY, job_config=cfg).result())).n)

    return http.cached("bigquery", f"{pkg}|{start}|{end}", run)
