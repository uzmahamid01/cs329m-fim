"""Build a self-contained HTML page from a template.

Templates mark two insertion points:
    /*__MARKDOWN_JS__*/          replaced with markdown.js (escape-first Markdown renderer)
    /*__DATA__*/null             replaced with the page's JSON data
"""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def build(template: Path, data: dict, out: Path) -> Path:
    page = template.read_text()
    for marker in ("/*__MARKDOWN_JS__*/", "/*__DATA__*/null"):
        if marker not in page:
            raise ValueError(f"{template.name} is missing the {marker} marker")
    # Escape every "<" so advisory text such as "</script>" or "<!--" can never end or confuse the
    # <script type="application/json"> block. < is valid JSON and parses back to "<".
    blob = json.dumps(data, default=str).replace("<", "\\u003c")
    page = page.replace("/*__MARKDOWN_JS__*/", (HERE / "markdown.js").read_text()).replace("/*__DATA__*/null", blob)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page)
    return out
