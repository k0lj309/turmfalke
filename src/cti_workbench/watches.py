"""Watches: saved searches that put new hits into an alert inbox.

Kinds and their spec (JSON):
  query   {"q": "...", "categories": [...]}       boolean search over new articles
  entity  {"entity": "<entity id>"}              articles naming an actor/malware/product
                                                  (+ leak-site victims for a ransomware group)
  ransom  {"countries": [...], "sectors": [...], "groups": [...], "q": "acme, example.de"}
          q: victim names or domains, comma-separated; any one of them matches
                                                  new ransomware leak-site victims
  kev     {"terms": [...]}                        CVEs, vendors or products added to CISA KEV

Query syntax: words match whole words, case-insensitive ("zero-day" = "zero day");
"exact phrase"; prefix*; AND (or just a space), OR, NOT or -word; ( ); title:word
only searches the headline; /regex/ for anything else.

A watch only alerts on items first seen after it was created (`checked`): it never floods
the inbox with history. "Test" shows what it would have found in the last 30 days.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from fastapi import APIRouter, Body, HTTPException

from .db import Database
from .catalog import DEFAULT
from .matching import term_to_regex

KINDS = ("builder", "query", "entity", "ransom", "kev")
ENTITY_TYPES = ("actor", "malware", "ransomware", "product")
WHERE = ("title", "summary", "full")
MAX_ROWS, MAX_ITEMS = 8, 40
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
NEW_ARTICLE_DAYS = 7   # a newly fetched article older than this (e.g. a new feed's history) is not news
NEW_ENTRY_DAYS = 14    # same for leak-site posts and KEV additions
PREVIEW_DAYS = 30
FULLTEXT_MAX = 60          # full-text fetches per refresh, at most
FULLTEXT_CHARS = 120_000   # matching looks at this much of a story
FULLTEXT_SKIP = {"ransomware"}  # leak-post feed: nothing more to read on the page
KEEP_READ_DAYS = 90


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _iso(dt: datetime) -> str:
    return dt.isoformat()


# --- query language -------------------------------------------------------------


class QueryError(ValueError):
    pass


@dataclass
class Term:
    text: str
    rx: re.Pattern
    title_only: bool = False

    def match(self, title: str, text: str) -> bool:
        return bool(self.rx.search(title if self.title_only else text))


@dataclass
class Op:
    op: str  # and | or | not
    args: list

    def match(self, title: str, text: str) -> bool:
        if self.op == "and":
            return all(a.match(title, text) for a in self.args)
        if self.op == "or":
            return any(a.match(title, text) for a in self.args)
        return not self.args[0].match(title, text)


_WORD = re.compile(r'[^\s()"]+')


def _tokens(q: str) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    i = 0
    while i < len(q):
        ch = q[i]
        if ch.isspace():
            i += 1
            continue
        if ch in "()":
            out.append((ch, None))
            i += 1
            continue
        title_only = False
        if q[i:i + 6].lower() == "title:":
            title_only = True
            i += 6
        elif ch == "-" and i + 1 < len(q) and not q[i + 1].isspace() and q[i + 1] != "-":
            out.append(("NOT", None))
            i += 1
            continue
        if q[i:i + 1] == '"':
            j = q.find('"', i + 1)
            if j < 0:
                raise QueryError("A quote is not closed")
            out.append(("TERM", (q[i + 1:j], title_only)))
            i = j + 1
            continue
        if q[i:i + 1] == "/":  # /regex/ may contain spaces and brackets
            j = q.find("/", i + 1)
            if j < 0:
                raise QueryError("A /regex/ is not closed")
            out.append(("TERM", (q[i:j + 1], title_only)))
            i = j + 1
            continue
        m = _WORD.match(q, i)
        if not m:
            raise QueryError("title: needs a word or a \"phrase\" after it")
        word = m.group(0)
        i = m.end()
        if not title_only and word in ("AND", "OR", "NOT"):
            out.append((word, None))
        else:
            out.append(("TERM", (word, title_only)))
    return out


class _Parser:
    def __init__(self, tokens: list[tuple[str, Any]]):
        self.t = tokens
        self.i = 0

    def peek(self) -> str | None:
        return self.t[self.i][0] if self.i < len(self.t) else None

    def take(self) -> tuple[str, Any]:
        tok = self.t[self.i]
        self.i += 1
        return tok

    def parse(self):
        if not self.t:
            raise QueryError("The search is empty")
        node = self.or_()
        if self.i < len(self.t):
            raise QueryError("A ) has no matching (" if self.peek() == ")" else "Unexpected word")
        return node

    def or_(self):
        args = [self.and_()]
        while self.peek() == "OR":
            self.take()
            args.append(self.and_())
        return args[0] if len(args) == 1 else Op("or", args)

    def and_(self):
        args = [self.not_()]
        while self.peek() in ("AND", "NOT", "TERM", "("):
            if self.peek() == "AND":
                self.take()
            args.append(self.not_())
        return args[0] if len(args) == 1 else Op("and", args)

    def not_(self):
        if self.peek() == "NOT":
            self.take()
            return Op("not", [self.not_()])
        return self.atom()

    def atom(self):
        kind = self.peek()
        if kind is None:
            raise QueryError("The search ends with an operator")
        if kind == "(":
            self.take()
            node = self.or_()
            if self.peek() != ")":
                raise QueryError("A ( is not closed")
            self.take()
            return node
        if kind == "TERM":
            text, title_only = self.take()[1]
            rx = term_to_regex(text)
            if not rx:
                raise QueryError(f"Cannot use {text!r} as a search term")
            return Term(text, re.compile(rx, re.IGNORECASE), title_only)
        raise QueryError(f"{kind} needs a word on both sides" if kind in ("AND", "OR") else f"Unexpected {kind}")


def parse(q: str):
    """Compile a search; raises QueryError with a message for the user."""
    node = _Parser(_tokens(q.strip())).parse()
    positive = [n for n in _walk(node, False) if n]
    if not positive:
        raise QueryError("The search needs at least one word that must match (not only NOT)")
    return node


def _walk(node, negated: bool):
    if isinstance(node, Term):
        yield node if not negated else None
    else:
        for a in node.args:
            yield from _walk(a, negated ^ (node.op == "not"))


# --- specs ------------------------------------------------------------------------


def _strs(v: Any, limit: int = 50) -> list[str]:
    if isinstance(v, str):
        v = re.split(r"[,\n]", v)
    return [str(x).strip()[:120] for x in (v or []) if str(x).strip()][:limit]


def clean_spec(kind: str, spec: dict, catalog=DEFAULT) -> dict:
    """Validate and normalise a watch definition; raises ValueError for the user."""
    if not isinstance(spec, dict):
        raise ValueError("Expected a watch definition")
    if kind not in KINDS:
        raise ValueError("Unknown kind of watch")
    if kind == "builder":
        return _clean_builder(spec, catalog)
    if kind == "query":
        q = str(spec.get("q") or "").strip()[:2000]
        parse(q)
        return {"q": q, "categories": _strs(spec.get("categories")), "fulltext": bool(spec.get("fulltext"))}
    if kind == "entity":
        eid = str(spec.get("entity") or "")
        if eid not in catalog.by_id:
            raise ValueError("Pick an actor, malware, ransomware group or product from the list")
        return {"entity": eid, "fulltext": bool(spec.get("fulltext"))}
    if kind == "ransom":
        out = {
            "countries": sorted({c.upper()[:2] for c in _strs(spec.get("countries")) if len(c) >= 2}),
            "sectors": _strs(spec.get("sectors")),
            "groups": [g.lower() for g in _strs(spec.get("groups"))],
            "q": ", ".join(victim_terms(spec.get("q"))),
        }
        if not any(out.values()):
            raise ValueError("Set at least one country, group or victim name: otherwise every victim would alert")
        return out
    terms = _strs(spec.get("terms"))
    if not terms:
        raise ValueError("Add at least one CVE, vendor or product")
    return {"terms": terms}


def _clean_item(it: Any, catalog=DEFAULT) -> dict | None:
    if not isinstance(it, dict):
        return None
    t = it.get("t")
    if t == "collection":
        name = str(it.get("name", ""))
        if name not in catalog.collections:
            raise ValueError(f"Unknown collection {name}")
        return {"t": t, "name": name}
    if t == "entity":
        eid = str(it.get("id") or "")
        if eid not in catalog.by_id:
            raise ValueError(f"Unknown name in the catalog: {eid}")
        return {"t": "entity", "id": eid}
    if t == "type":
        typ = str(it.get("type") or "")
        if typ not in ENTITY_TYPES:
            raise ValueError("Unknown kind of name")
        return {"t": "type", "type": typ}
    if t == "cve":
        return {"t": "cve", "kev": bool(it.get("kev"))}
    if t == "word":
        q = str(it.get("q") or "").strip()
        if len(q) > 120:
            raise ValueError("Use at most 120 characters per word or phrase")
        if not q:
            return None
        if not term_to_regex(q):
            raise ValueError(f"Can't search for “{q}”")
        return {"t": "word", "q": q}
    if t == "list":
        try:
            return {"t": "list", "id": int(it.get("id"))}
        except (TypeError, ValueError):
            raise ValueError("Unknown keyword list") from None
    raise ValueError("Unknown building block")


def builder_rows(spec):
    yield from spec.get("rows", [])
    for group in spec.get("groups", []):
        if isinstance(group, list):
            yield from group


def _clean_builder(spec: dict, catalog=DEFAULT) -> dict:
    categories = _strs(spec.get("categories"), limit=51)
    if len(categories) > 50:
        raise ValueError("Select at most 50 categories")
    raw_rows = spec.get("rows", [])
    if "groups" in spec:
        groups = spec["groups"]
        if not isinstance(groups, list) or not groups or not all(isinstance(g, list) for g in groups):
            raise ValueError("Provide at least one group of conditions")
        if not isinstance(raw_rows, list) or len(raw_rows) + sum(map(len, groups)) > MAX_ROWS:
            raise ValueError(f"Use at most {MAX_ROWS} rows across all groups")
        positive = [_clean_rows(g, catalog) for g in groups]
        exclusions = _clean_rows(raw_rows, catalog)
        if any(not g or any(r["op"] != "any" for r in g) for g in positive):
            raise ValueError("Add a positive condition to each OR group")
        if any(r["op"] != "not" for r in exclusions):
            raise ValueError("Only global exclusions belong outside groups")
        where = spec.get("where", "summary")
        if where not in WHERE:
            raise ValueError("Invalid search scope")
        return {"groups": positive, "rows": exclusions, "where": where, "categories": categories}
    rows = _clean_rows(raw_rows, catalog)
    if not any(r["op"] == "any" for r in rows):
        raise ValueError("Add at least one condition a story must meet (not only exclusions)")
    where = spec.get("where") if spec.get("where") in WHERE else "summary"
    return {"rows": rows, "where": where, "categories": categories}


def _clean_rows(raw_rows, catalog=DEFAULT):
    rows = []
    if not isinstance(raw_rows, list) or len(raw_rows) > MAX_ROWS:
        raise ValueError(f"Expected a list of at most {MAX_ROWS} rows")
    for r in raw_rows:
        if not isinstance(r, dict) or r.get("op", "any") not in ("any", "not"):
            raise ValueError("Invalid condition")
        items, seen = [], set()
        raw_items = r.get("items", [])
        if not isinstance(raw_items, list) or len(raw_items) > MAX_ITEMS:
            raise ValueError(f"Expected a list of at most {MAX_ITEMS} items")
        for it in raw_items:
            c = _clean_item(it, catalog)
            if not c:
                raise ValueError("Invalid building block")
            key = json.dumps(c, sort_keys=True)
            if key not in seen:
                seen.add(key)
                items.append(c)
        if items:
            rows.append({"op": "not" if r.get("op") == "not" else "any", "items": items})
    return rows


# --- matching ---------------------------------------------------------------------


def victim_terms(q) -> list[str]:
    """The names or domains of a ransomware watch: comma- or line-separated, up to 100."""
    terms = q if isinstance(q, list) else re.split(r"[,\n]", str(q or ""))
    seen: dict[str, str] = {}
    for t in (str(t).strip()[:120] for t in terms):
        if t and t.lower() not in seen:
            seen[t.lower()] = t
    return list(seen.values())[:100]


def victim_regex(q) -> re.Pattern | None:
    rxs = [term_to_regex(t) or re.escape(t) for t in victim_terms(q)]
    return re.compile("|".join(f"(?:{r})" for r in rxs), re.I) if rxs else None


class Matcher:
    """One watch, compiled. entity_index(article) -> set of entity ids (cached by the caller)."""

    def __init__(self, kind: str, spec: dict, entity_index: Callable[[dict], frozenset[str]]):
        self.kind, self.spec, self.index = kind, spec, entity_index
        self.query = parse(spec["q"]) if kind == "query" else None
        self.cats = {c.lower() for c in spec.get("categories", [])}
        self.catalog = DEFAULT
        ent = self.catalog.by_id.get(spec.get("entity", ""))
        self.rl_groups = {g.lower() for g in ent.rl_groups} if ent else set()
        self.victim_q = victim_regex(spec.get("q")) if kind == "ransom" else None
        self.kev_terms = [(t.upper(), re.compile(term_to_regex(t) or re.escape(t), re.I)) for t in spec.get("terms", [])]
        self.fulltext = (bool(spec.get("fulltext")) and kind in ("query", "entity")) or (kind == "builder" and spec.get("where") == "full")
        self.kev_set: set[str] = set()
        self.lists: dict[int, re.Pattern] = {}
        self.words: dict[str, re.Pattern] = {}
        if kind == "builder":
            for r in builder_rows(spec):
                for it in r["items"]:
                    if it["t"] == "word":
                        self.words[it["q"]] = re.compile(term_to_regex(it["q"]), re.I)

    def prepare(self, db: Database) -> "Matcher":
        """Builder watches also need the KEV catalog and the keyword lists."""
        self.catalog = db.catalog
        ent = self.catalog.by_id.get(self.spec.get("entity"))
        if ent:
            self.rl_groups = {g.lower() for g in ent.rl_groups} if self.catalog.records[ent.id]["enabled"] else set()
        if self.kind == "builder":
            items = [it for r in builder_rows(self.spec) for it in r["items"]]
            if any(it["t"] == "cve" and it["kev"] for it in items):
                self.kev_set = {r["cve"] for r in db.query("SELECT cve FROM kev")}
            ids = {it["id"] for it in items if it["t"] == "list"}
            for row in db.query(f"SELECT id, terms FROM keyword_lists WHERE id IN ({','.join('?' * len(ids))})", tuple(ids)) if ids else []:
                rxs = [x for x in (term_to_regex(t) for t in json.loads(row["terms"] or "[]")) if x]
                if rxs:
                    self.lists[row["id"]] = re.compile("|".join(rxs), re.I)
        return self

    def _item(self, it: dict, text: str, ents: frozenset[str] | set[str], cves: set[str]) -> bool:
        t = it["t"]
        if t == "collection":
            return bool(ents & self.catalog.collections.get(it["name"], set()))
        if t == "entity":
            return it["id"] in ents
        if t == "type":
            return any(self.catalog.by_id[e].type == it["type"] for e in ents if e in self.catalog.by_id)
        if t == "cve":
            return bool(cves & self.kev_set) if it["kev"] else bool(cves)
        if t == "word":
            return bool(self.words[it["q"]].search(text))
        if t == "list":
            rx = self.lists.get(it["id"])
            return bool(rx and rx.search(text))
        return False

    def _rows(self, text: str, ents, cves: set[str]) -> bool:
        def hit(row):
            return any(self._item(it, text, ents, cves) for it in row["items"])

        if not all(hit(r) == (r["op"] == "any") for r in self.spec["rows"]):
            return False
        return "groups" not in self.spec or any(all(map(hit, group)) for group in self.spec["groups"])

    def _builder_hit(self, a: dict) -> str | None:
        s = self.spec
        if s["categories"] and a["category"].lower() not in {c.lower() for c in s["categories"]}:
            return None
        if s["where"] == "title":
            text = a["title"]
            ents = self.catalog.matcher.find(text, a.get("source", ""))
        else:
            text = f"{a['title']}\n{a['summary']}"
            ents = self.index(a)
        summary_hit = self._rows(text, ents, set(map(str.upper, _CVE.findall(text))))
        body = self._body(a)
        if body:
            text += f"\n{body}"
            ents = set(ents) | self.catalog.matcher.find(body, a.get("source", ""))
            if not self._rows(text, ents, set(map(str.upper, _CVE.findall(text)))):
                return None
            if not summary_hit:
                return "full text"
        return "summary" if summary_hit else None

    @property
    def uses_articles(self) -> bool:
        return self.kind in ("builder", "query", "entity")

    @property
    def uses_victims(self) -> bool:
        return self.kind == "ransom" or bool(self.rl_groups)

    def article(self, a: dict) -> bool:
        return self.article_hit(a) is not None

    def article_hit(self, a: dict) -> str | None:
        """'summary' when the headline or summary matches, 'full text' when only the story's text does."""
        if self.kind == "builder":
            return self._builder_hit(a)
        if self.kind == "query":
            if self.cats and a["category"].lower() not in self.cats:
                return None
            text = f"{a['title']}\n{a['summary']}"
            body = self._body(a)
            if body and not self.query.match(a["title"], f"{text}\n{body}"):
                return None
            if self.query.match(a["title"], text):
                return "summary"
            return "full text" if body else None
        if self.kind != "entity":
            return None
        if self.spec["entity"] in self.index(a):
            return "summary"
        body = self._body(a)
        return "full text" if body and self.spec["entity"] in self.catalog.matcher.find(body, a.get("source", "")) else None

    def _body(self, a: dict) -> str:
        return (a.get("content") or "")[:FULLTEXT_CHARS] if self.fulltext else ""

    def victim(self, v: dict) -> bool:
        if self.kind == "entity":
            return v["grp"].lower() in self.rl_groups
        s = self.spec
        if s["countries"] and v["country"] not in s["countries"]:
            return False
        if s["sectors"] and v["sector"].lower() not in {x.lower() for x in s["sectors"]}:
            return False
        if s["groups"] and v["grp"].lower() not in s["groups"]:
            return False
        return not self.victim_q or bool(self.victim_q.search(f"{v['victim']} {v['domain']}"))

    def kev(self, k: dict) -> bool:
        hay = f"{k['vendor'] or ''} {k['product'] or ''} {k['name'] or ''}"
        return any(t == k["cve"] or rx.search(hay) for t, rx in self.kev_terms)


def _article_alert(a: dict, how: str = "summary") -> dict:
    detail = a["category"] + (" · found in the full text" if how == "full text" else "")
    return {"ref": a["id"], "title": a["title"], "link": a["link"], "source": a["source"], "detail": detail, "happened": a["published"]}


def _victim_alert(v: dict) -> dict:
    where = " · ".join(x for x in (v["country"], v["sector"]) if x)
    return {"ref": f"rv:{v['id']}", "title": f"{v['victim']} — {v['grp']}", "link": v["url"],
            "source": "Ransomware leak site", "detail": where, "happened": v["discovered"]}


def _kev_alert(k: dict) -> dict:
    return {"ref": f"kev:{k['cve']}", "title": f"{k['cve']} added to CISA KEV: {k['name'] or ''}".strip(),
            "link": f"https://nvd.nist.gov/vuln/detail/{k['cve']}", "source": "CISA KEV",
            "detail": " ".join(x for x in (k["vendor"], k["product"]) if x), "happened": k["date_added"] or ""}


_ARTICLES = (
    "SELECT a.id, a.title, a.summary, a.link, a.published, a.content, f.name AS source, f.category "
    "FROM articles a JOIN feeds f ON f.id = a.feed_id WHERE f.enabled = 1 AND "
)


def find(db: Database, m: Matcher, *, seen_since: str | None = None, days: int = PREVIEW_DAYS) -> list[dict]:
    """Hits as alert dicts, newest first. seen_since: only items first seen after it (live run);
    otherwise everything published in the last `days` (the Test preview)."""
    now = _now()
    hits: list[dict] = []
    m.prepare(db)
    if m.uses_articles:
        sql = _ARTICLES if m.fulltext else _ARTICLES.replace("a.content,", "a.content IS NOT NULL AND a.content != '' AS cached,")
        if seen_since:
            rows = db.query(sql + "a.fetched >= ? AND a.published >= ?", (seen_since, _iso(now - timedelta(days=NEW_ARTICLE_DAYS))))
        else:
            rows = db.query(sql + "a.published >= ?", (_iso(now - timedelta(days=days)),))
        m.coverage = {"cached": 0, "feed_only": 0}
        for a in map(dict, rows):
            m.coverage["cached" if a.get("content") or a.get("cached") else "feed_only"] += 1
            how = m.article_hit(a)
            if how:
                hits.append(_article_alert(a, how))
    if m.uses_victims:
        if seen_since:
            rows = db.query("SELECT * FROM ransom_victims WHERE seen != '' AND seen >= ? AND discovered >= ?",
                            (seen_since, _iso(now - timedelta(days=NEW_ENTRY_DAYS))))
        else:
            rows = db.query("SELECT * FROM ransom_victims WHERE discovered >= ?", (_iso(now - timedelta(days=days)),))
        hits += [_victim_alert(v) for v in map(dict, rows) if m.victim(v)]
    if m.kind == "kev":
        if seen_since:
            rows = db.query("SELECT * FROM kev WHERE seen != '' AND seen >= ? AND date_added >= ?",
                            (seen_since, (now - timedelta(days=NEW_ENTRY_DAYS)).date().isoformat()))
        else:
            rows = db.query("SELECT * FROM kev WHERE date_added >= ?", ((now - timedelta(days=days)).date().isoformat(),))
        hits += [_kev_alert(k) for k in map(dict, rows) if m.kev(k)]
    hits.sort(key=lambda x: x["happened"], reverse=True)
    return hits


def run(db: Database, entity_index: Callable[[dict], frozenset[str]]) -> int:
    """After a refresh: put new hits of every enabled watch into the inbox. Returns how many."""
    started = _iso(_now())
    new = 0
    for w in db.query("SELECT * FROM watches WHERE enabled = 1"):
        try:
            m = Matcher(w["kind"], json.loads(w["spec"]), entity_index)
        except (ValueError, KeyError):
            continue  # a broken watch must not stop the others
        hits = find(db, m, seen_since=w["checked"])
        with db.tx() as c:
            inserted = c.executemany(
                "INSERT OR IGNORE INTO alerts(watch_id, ref, title, link, source, detail, happened, created) VALUES(?,?,?,?,?,?,?,?)",
                [(w["id"], h["ref"], h["title"], h["link"], h["source"], h["detail"], h["happened"], started) for h in hits],
            )
            new += inserted.rowcount
            c.execute("UPDATE watches SET checked = ? WHERE id = ?", (started, w["id"]))
    with db.tx() as c:
        c.execute("DELETE FROM alerts WHERE read = 1 AND created < ?", (_iso(_now() - timedelta(days=KEEP_READ_DAYS)),))
    return new


BACKFILL_DAYS = 7


def backfill(db: Database, wid: int, entity_index: Callable[[dict], frozenset[str]], days: int = BACKFILL_DAYS) -> int:
    """On request only: put the watch's matches from the last `days` into the inbox, so a new
    watch shows what it catches right away. Real items only; ones already there are skipped."""
    w = db.one("SELECT * FROM watches WHERE id = ?", (wid,))
    if not w:
        return 0
    m = Matcher(w["kind"], json.loads(w["spec"]), entity_index)
    hits = find(db, m, days=max(1, min(days, PREVIEW_DAYS)))
    now = _iso(_now())
    with db.tx() as c:
        inserted = c.executemany(
            "INSERT OR IGNORE INTO alerts(watch_id, ref, title, link, source, detail, happened, created) VALUES(?,?,?,?,?,?,?,?)",
            [(wid, h["ref"], h["title"], h["link"], h["source"], h["detail"], h["happened"], now) for h in hits])
        return inserted.rowcount


def fulltext_candidates(db: Database) -> list[dict]:
    """New articles whose page should be read before the watches run: only when a watch asks for
    full text, only stories it could still alert on, each page once."""
    want = []
    for w in db.query("SELECT kind, spec, checked FROM watches WHERE enabled = 1 AND kind IN ('builder', 'query', 'entity')"):
        spec = json.loads(w["spec"])
        if spec.get("fulltext") or spec.get("where") == "full":
            want.append((w["checked"], {c.lower() for c in spec.get("categories", [])} if w["kind"] in ("query", "builder") else set()))
    if not want:
        return []
    since = min(c for c, _ in want)
    cats = set().union(*(c for _, c in want)) if all(c for _, c in want) else None  # None = every category
    rows = db.query(
        "SELECT a.id, a.link, lower(f.category) AS cat FROM articles a JOIN feeds f ON f.id = a.feed_id "
        "WHERE f.enabled = 1 AND a.content IS NULL AND a.fetched >= ? AND a.published >= ? ORDER BY a.fetched DESC",
        (since, _iso(_now() - timedelta(days=NEW_ARTICLE_DAYS))))
    keep = [dict(r) for r in rows if (r["cat"] in cats if cats is not None else r["cat"] not in FULLTEXT_SKIP)]
    return keep[:FULLTEXT_MAX]


def unread(db: Database) -> int:
    return db.one("SELECT COUNT(*) AS n FROM alerts a JOIN watches w ON w.id = a.watch_id WHERE a.read = 0 AND w.enabled = 1")["n"]


def new_since(db: Database, since: str) -> list[dict]:
    rows = db.query(
        "SELECT a.id, a.title, a.source, w.name AS watch FROM alerts a JOIN watches w ON w.id = a.watch_id "
        "WHERE a.created > ? AND a.read = 0 AND w.enabled = 1 AND NOT a.suppressed ORDER BY a.id DESC", (since,))
    return [dict(r) for r in rows]


def export(db: Database) -> list[dict]:
    return [{"name": r["name"], "kind": r["kind"], "spec": json.loads(r["spec"]), "enabled": bool(r["enabled"])}
            for r in db.query("SELECT * FROM watches ORDER BY id")]


def list_items(spec):
    for row in builder_rows(spec):
        for item in row["items"]:
            if item["t"] == "list":
                yield item


def protect_lists(c, ids):
    for watch in c.execute("SELECT name, spec FROM watches WHERE kind='builder'"):
        if any(it["id"] in ids for it in list_items(json.loads(watch["spec"]))):
            raise HTTPException(409, f'Keyword list is used by watch “{watch["name"]}”')


def validate_lists(c, spec):
    ids = {it["id"] for it in list_items(spec)}
    if ids and ids.difference(r["id"] for r in c.execute("SELECT id FROM keyword_lists")):
        raise ValueError("Unknown keyword list")


def create(db: Database, name: str, kind: str, spec: dict, enabled: bool = True) -> int:
    spec = clean_spec(kind, spec, db.catalog)
    with db.tx() as c:
        return insert_watch(c, name, kind, spec, enabled)


def insert_watch(c, name, kind, spec, enabled):
    """Insert a cleaned spec within the caller's transaction."""
    now = _iso(_now())
    validate_lists(c, spec)
    return c.execute("INSERT INTO watches(name, kind, spec, enabled, created, checked) VALUES(?,?,?,?,?,?)",
                     (name.strip()[:120] or kind, kind, json.dumps(spec), int(enabled), now, now)).lastrowid


# --- API ----------------------------------------------------------------------------


def router(db: Database, entity_index: Callable[[dict], frozenset[str]]) -> APIRouter:
    r = APIRouter()

    def _row(w) -> dict:
        n = w if "total" in w.keys() else db.one("SELECT COUNT(*) AS total, COALESCE(SUM(read = 0), 0) AS unread FROM alerts WHERE watch_id = ?", (w["id"],))
        return {"id": w["id"], "name": w["name"], "kind": w["kind"], "spec": json.loads(w["spec"]), "enabled": bool(w["enabled"]),
                "created": w["created"], "checked": w["checked"], "muted_until": w["muted_until"], "last_match": w["last_match"], "total": n["total"], "unread": n["unread"]}

    def _get(wid: int):
        w = db.one("SELECT * FROM watches WHERE id = ?", (wid,))
        if not w:
            raise HTTPException(404, "watch not found")
        return w

    def _bad(exc: Exception) -> HTTPException:
        return HTTPException(400, str(exc))

    @r.get("/api/watches")
    def list_watches():
        return {"watches": [_row(w) for w in db.query("SELECT w.*, COUNT(a.id) AS total, COALESCE(SUM(a.read=0),0) AS unread FROM watches w LEFT JOIN alerts a ON w.id=a.watch_id GROUP BY w.id ORDER BY w.name COLLATE NOCASE")], "unread": unread(db)}

    @r.post("/api/watches")
    def add_watch(body: dict = Body(...)):
        try:
            wid = create(db, str(body.get("name") or ""), str(body.get("kind")), body.get("spec") or {}, bool(body.get("enabled", True)))
        except ValueError as exc:
            raise _bad(exc) from None
        return _row(_get(wid))

    @r.patch("/api/watches/{wid}")
    def edit_watch(wid: int, body: dict = Body(...)):
        w = _get(wid)
        spec = {}
        sets, params = [], []
        if "name" in body:
            sets.append("name = ?")
            params.append(str(body["name"]).strip()[:120] or w["name"])
        if "mute_hours" in body:
            hours = body["mute_hours"]
            if hours not in (0, 24, 168):
                raise HTTPException(400, "Choose 24 hours or seven days")
            sets.append("muted_until = ?")
            params.append(_iso(_now() + timedelta(hours=hours)) if hours else None)
        if "enabled" in body:
            sets.append("enabled = ?")
            params.append(int(bool(body["enabled"])))
            if body["enabled"] and not w["enabled"]:  # don't flood with what came in while it was off
                sets.append("checked = ?")
                params.append(_iso(_now()))
        if "spec" in body or "kind" in body:
            try:
                kind = str(body.get("kind") or w["kind"])
                spec = clean_spec(kind, body.get("spec") or json.loads(w["spec"]), db.catalog)
            except ValueError as exc:
                raise _bad(exc) from None
            sets += ["kind = ?", "spec = ?"]
            params += [kind, json.dumps(spec)]
        if sets:
            with db.tx() as c:
                try:
                    validate_lists(c, spec)
                except ValueError as exc:
                    raise _bad(exc) from None
                c.execute(f"UPDATE watches SET {', '.join(sets)} WHERE id = ?", (*params, wid))
        return _row(_get(wid))

    @r.delete("/api/watches/{wid}")
    def delete_watch(wid: int):
        _get(wid)
        with db.tx() as c:
            c.execute("DELETE FROM alerts WHERE watch_id = ?", (wid,))
            c.execute("DELETE FROM watches WHERE id = ?", (wid,))
        return {"ok": True}

    @r.post("/api/watches/{wid}/backfill")
    def backfill_watch(wid: int, body: dict = Body(default={})):
        _get(wid)
        try:
            added = backfill(db, wid, entity_index, int((body or {}).get("days") or BACKFILL_DAYS))
        except ValueError as exc:
            raise _bad(exc) from None
        return {"added": added, "watch": _row(_get(wid))}

    @r.post("/api/watches/preview")
    def preview(body: dict = Body(...)):
        try:
            kind = str(body.get("kind"))
            m = Matcher(kind, clean_spec(kind, body.get("spec") or {}, db.catalog), entity_index)
            with db.tx() as c:
                validate_lists(c, m.spec)
        except ValueError as exc:
            raise _bad(exc) from None
        hits = find(db, m)
        today = _now().date()
        per_day = [0] * PREVIEW_DAYS
        for x in hits:
            try:
                d = (today - datetime.fromisoformat(x["happened"].replace("Z", "+00:00")).date()).days
            except ValueError:
                continue
            if 0 <= d < PREVIEW_DAYS:
                per_day[PREVIEW_DAYS - 1 - d] += 1
        details(db, hits_info := [dict(x, watch_id=0, ref=x["ref"]) for x in hits[:25]], entity_index, spec_for={0: (kind, m.spec)})
        return {"coverage": getattr(m, "coverage", None), "days": PREVIEW_DAYS, "count": len(hits), "items": hits_info, "per_day": per_day,
                "sources": len({x["source"] for x in hits})}

    from .inbox import register
    register(r, db, entity_index)
    return r


# Keep existing public helpers available to callers.
def details(*args, **kwargs):
    from .explanations import details as explain
    return explain(*args, **kwargs)


def _context_marks(*args, **kwargs):
    from .explanations import _context_marks as marks
    return marks(*args, **kwargs)


def _snippet(*args, **kwargs):
    from .explanations import _snippet as snippet
    return snippet(*args, **kwargs)
