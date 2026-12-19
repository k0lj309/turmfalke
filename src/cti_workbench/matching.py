"""Keyword-list matching, scoring and grouping of duplicate stories."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

PRIORITY_WEIGHT = {3: 100, 2: 10, 1: 1}


@dataclass
class KeywordList:
    id: int
    name: str
    color: str
    priority: int
    terms: list[str]
    pattern: re.Pattern | None = field(default=None, repr=False)

    def compile(self) -> "KeywordList":
        self.pattern = compile_terms(self.terms)
        return self


def term_to_regex(term: str) -> str | None:
    term = term.strip()
    if not term:
        return None
    if len(term) > 2 and term.startswith("/") and term.endswith("/"):
        body = term[1:-1]
        try:
            re.compile(body)
        except re.error:
            return None
        return f"(?:{body})"
    prefix = term.endswith("*")
    core = term.rstrip("*").strip()
    if not core:
        return None
    # Spaces and hyphens are interchangeable: "zero-day" matches "zero day".
    parts = [re.escape(p) for p in re.split(r"[\s\-]+", core) if p]
    body = r"[\s\-]?".join(parts)
    tail = r"[\w.\-]*" if prefix else r"(?![\w])"
    return rf"(?<![\w]){body}{tail}"


_WORD_START = r"(?<![\w])"


def compile_terms(terms: list[str]) -> re.Pattern | None:
    # The word-start check is shared by all plain terms instead of repeated per term:
    # same matches, about 9x faster on a typical list.
    plain, custom = [], []
    for t in terms:
        rx = term_to_regex(t)
        if not rx:
            continue
        if rx.startswith(_WORD_START):
            plain.append(rx[len(_WORD_START):])
        else:  # /regex/ terms are used as written
            custom.append(rx)
    alts = ([f"{_WORD_START}(?:{'|'.join(plain)})"] if plain else []) + custom
    return re.compile("|".join(alts), re.IGNORECASE) if alts else None


def find_matches(text: str, lists: list[KeywordList]) -> list[dict]:
    """Which lists match the text, and with which words (as they appear)."""
    hits = []
    for kl in lists:
        if not kl.pattern:
            continue
        words: dict[str, str] = {}
        for m in kl.pattern.finditer(text):
            w = m.group(0)
            words.setdefault(w.lower(), w)
        if words:
            hits.append(
                {
                    "list_id": kl.id,
                    "name": kl.name,
                    "color": kl.color,
                    "priority": kl.priority,
                    "words": list(words.values())[:12],
                }
            )
    hits.sort(key=lambda h: -h["priority"])
    return hits


def score(matches: list[dict], title_text: str, lists_by_id: dict[int, KeywordList]) -> int:
    """Priority weight per matched list; a match in the title counts double."""
    total = 0
    for h in matches:
        w = PRIORITY_WEIGHT.get(h["priority"], 1)
        kl = lists_by_id.get(h["list_id"])
        in_title = bool(kl and kl.pattern and kl.pattern.search(title_text))
        total += w * (2 if in_title else 1)
    return total


# --- duplicate grouping -----------------------------------------------------

_STOP = set(
    """a an the and or of to in on for with by from at as is are was were be been it its this that
    new over after into via how why what who your you our we they their has have had not but more
    than up out about amid under against says said report reports warns warn update updates
    researchers attack attacks attackers hackers hacker security cyber cybersecurity""".split()
)
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def title_tokens(title: str) -> set[str]:
    words = re.findall(r"[a-z0-9][a-z0-9\-]+", title.lower())
    return {w for w in words if w not in _STOP and len(w) > 2}


def group_duplicates(items: list[dict], window_hours: int = 72, threshold: float = 0.5) -> list[dict]:
    """Fold articles about the same story into the first (best-ranked) one.

    items must already be sorted best-first. Two articles from *different*
    sources are the same story if they share a CVE id in the title or their
    title words overlap enough (Jaccard >= threshold, at least 3 shared words).
    Returns the leading items, each with a "dupes" list.
    """
    leaders: list[dict] = []
    meta: list[tuple[set[str], set[str], datetime, set[str]]] = []
    for it in items:
        toks = title_tokens(it["title"])
        cves = {c.upper() for c in _CVE.findall(it["title"])}
        ts = datetime.fromisoformat(it["published"])
        placed = False
        for leader, (ltoks, lcves, lts, lsources) in zip(leaders, meta):
            if it["source"] in lsources:
                continue
            if abs((ts - lts).total_seconds()) > window_hours * 3600:
                continue
            shared = toks & ltoks
            union = toks | ltoks
            same = bool(cves & lcves) or (
                union and len(shared) >= 3 and len(shared) / len(union) >= threshold
            )
            if same:
                leader["dupes"].append(
                    {k: it[k] for k in ("id", "title", "link", "source", "published", "read")}
                )
                lsources.add(it["source"])
                placed = True
                break
        if not placed:
            it["dupes"] = []
            leaders.append(it)
            meta.append((toks, cves, ts, {it["source"]}))
    return leaders
