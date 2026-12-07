"""Chief of Staff worker session classifier (Wave 0 C-NAME / C-WORKER contract)."""

from __future__ import annotations

import re

CWD_SEGMENT = "/.local/state/chief-of-staff/"
OPENER_RE = re.compile(
    r"^You are the [A-Za-z -]{0,40}(?:worker|reviewer) for (?:task [0-9a-f]{16}\b|Chief of Staff)"
)
NAME_RE = re.compile(
    r"^cos-(?:[a-z][a-z0-9]*(?:-[a-z0-9]+)*-)?([0-9a-f]{8}|[0-9a-f]{16})-([1-9][0-9]{0,2})$"
)


def is_worker(cwd_candidates=(), first_user: str | None = None, titles=()) -> bool:
    """Return True when any C-WORKER predicate (P1, P2, P3) holds."""
    # P1: cwd candidate contains the Chief of Staff state path segment.
    for cwd in cwd_candidates or ():
        if isinstance(cwd, str) and CWD_SEGMENT in cwd:
            return True
    # P2: first non-meta user message (after leading whitespace) matches the brief opener.
    if isinstance(first_user, str) and OPENER_RE.search(first_user.lstrip()):
        return True
    # P3: custom title or agent name matches the C-NAME recognizer.
    for title in titles or ():
        if isinstance(title, str) and "\n" not in title and NAME_RE.search(title):
            return True
    return False


def row_is_worker(row) -> bool:
    """Classify a /search server row (P1 on cwd/resume_cwd, P2/P3 on title)."""
    if not isinstance(row, dict):
        return False
    cwd_candidates = [v for v in (row.get("cwd"), row.get("resume_cwd")) if isinstance(v, str)]
    title = row.get("title") if isinstance(row.get("title"), str) else None
    titles = (title,) if title is not None else ()
    return is_worker(cwd_candidates, title, titles)
