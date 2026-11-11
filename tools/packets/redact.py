"""Keep severity scores out of reviewer packets.

Reviewers judge priority from the advisory's technical content, without CVSS (see docs/RUBRIC.md).
Advisory text sometimes states the score or a severity label itself, and most reference links lead to
pages that show it, so packets pass both through here.
"""

from __future__ import annotations

import re

MARK = "[severity removed]"
ID_MARK = "[ID removed]"
LINK_MARK = "[link removed]"
# Advisory IDs lead straight to pages that show the CVSS score.
IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+|OSV-\d{4}-\d+)\b", re.I)
# A link whose address itself states a severity ("...-critical-vulnerability", "?cvss=9.8").
LOUD_URL = re.compile(r"https?://[^\s)<>\"'`]*?(?:critical|severity|cvss)[^\s)<>\"'`]*", re.I)
LEVEL = r"(?:critical|high|medium|moderate|low|none)"

PATTERNS = [
    # Full vectors: CVSS:3.1/AV:N/AC:L/...  and bare metric strings AV:N/AC:L/PR:N/...
    re.compile(r"\(?CVSS:\d\.\d(?:/[A-Za-z]{1,3}:[A-Za-z]{1,2})+\)?"),
    re.compile(r"\(?\b(?:AV|AT|AC|PR|UI|S|C|I|A|VC|VI|VA|SC|SI|SA):[A-Z](?:/(?:AV|AT|AC|PR|UI|S|C|I|A|VC|VI|VA|SC|SI|SA):[A-Z]){3,}\)?"),
    # "CVSS v3.1 base score: 9.8 (Critical)", "CVSS score of 7.5", "CVSSv3 7.5/10"
    re.compile(rf"\bCVSS\s*(?:v?\d(?:\.\d)?)?\s*(?:base\s*)?(?:score\s*)?(?:[:=]|of|is)?\s*\d{{1,2}}(?:\.\d)?(?:\s*/\s*10(?:\.0)?)?(?:\s*\(\s*{LEVEL}\s*\))?", re.I),
    # "Severity: High", "severity - critical", "Severity rating: Moderate"
    re.compile(rf"\bseverity(?:\s+(?:rating|level))?\s*(?:[:=\-]|is)\s*\**{LEVEL}\b\**", re.I),
    # "High severity", "critical-severity", "moderate risk"
    re.compile(rf"\b{LEVEL}[\s-]+(?:severity|risk)\b", re.I),
    # "rated as critical", "scored High", "classified as moderate"
    re.compile(rf"\b(?:rated|scored|classified|considered)\s+(?:as\s+)?\**{LEVEL}\b\**", re.I),
    # "9.8 (Critical)"
    re.compile(rf"\b\d{{1,2}}\.\d\s*\(\s*{LEVEL}\s*\)", re.I),
]
# A Markdown "Severity" or "CVSS" section whose content is only the score: drop heading + value.
SECTION = re.compile(r"^\s*#{1,6}\s*(?:severity|cvss[^\n]*|score)\s*\n+(?:[^\n]{0,60}\n?){1,2}(?=\n|$)", re.I | re.M)


def redact(text: str) -> tuple[str, int]:
    """Return (text with severity statements replaced by MARK, number of replacements)."""
    if not text:
        return "", 0
    text, n = SECTION.subn("", text)
    # Markdown links to such URLs: drop the whole [text](url), keeping the text.
    text, k = re.subn(r"\[([^\]\n]+)\]\(" + LOUD_URL.pattern + r"\)", rf"\1 {LINK_MARK}", text, flags=re.I)
    n += k
    for p, mark in [(LOUD_URL, LINK_MARK), (IDS, ID_MARK)] + [(p, MARK) for p in PATTERNS]:
        text, k = p.subn(mark, text)
        n += k
    text = re.sub(rf"(?:{re.escape(MARK)}[\s,;/]*){{2,}}", MARK + " ", text)  # collapse runs
    return text, n


FIX_PATH = re.compile(r"https?://(?:github\.com|gitlab\.com|bitbucket\.org)/[^/]+/[^/]+/(?:-/)?(?:commit|commits|pull|merge_requests|compare)/", re.I)
SCORE_SITES = re.compile(
    r"https?://(?:[^/]*\.)?(?:nvd\.nist\.gov|cve\.org|cve\.mitre\.org|osv\.dev|security\.snyk\.io|snyk\.io|huntr\.(?:dev|com)|"
    r"vuldb\.com|cvedetails\.com|access\.redhat\.com|security-tracker\.debian\.org|ubuntu\.com/security|"
    r"github\.com/advisories|github\.com/[^/]+/[^/]+/security/advisories|pypi\.org|exchange\.xforce)", re.I)


def fix_links(refs: list[dict]) -> list[str]:
    """Links to the fix itself (commit, pull request, merge request, compare view), deduplicated.
    Advisory databases and trackers are dropped: they display CVSS and severity."""
    out = []
    for r in refs:
        url = r.get("url", "")
        if SCORE_SITES.match(url):
            continue
        if r.get("type") == "FIX" or FIX_PATH.match(url):
            url = url.split("#")[0].rstrip("/")
            if url not in out:
                out.append(url)
    return out
