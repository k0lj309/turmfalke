"""Watches: saved searches that put new hits into an alert inbox.

Kinds and their spec (JSON):
  query   {"q": "...", "categories": [...]}       boolean search over new articles
  entity  {"entity": "<entity id>"}              articles naming an actor/malware/product
                                                  (+ leak-site victims for a ransomware group)
  ransom  {"countries": [...], "sectors": [...], "groups": [...], "q": "..."}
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

from . import entities
from .db import Database
from .matching import term_to_regex

KINDS = ("query", "entity", "ransom", "kev")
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


def clean_spec(kind: str, spec: dict) -> dict:
    """Validate and normalise a watch definition; raises ValueError for the user."""
    if kind not in KINDS:
        raise ValueError("Unknown kind of watch")
    if kind == "query":
        q = str(spec.get("q") or "").strip()[:2000]
        parse(q)
        return {"q": q, "categories": _strs(spec.get("categories")), "fulltext": bool(spec.get("fulltext"))}
    if kind == "entity":
        eid = str(spec.get("entity") or "")
        if eid not in entities.BY_ID:
            raise ValueError("Pick an actor, malware, ransomware group or product from the list")
        return {"entity": eid, "fulltext": bool(spec.get("fulltext"))}
    if kind == "ransom":
        out = {
            "countries": sorted({c.upper()[:2] for c in _strs(spec.get("countries")) if len(c) >= 2}),
            "sectors": _strs(spec.get("sectors")),
            "groups": [g.lower() for g in _strs(spec.get("groups"))],
            "q": str(spec.get("q") or "").strip()[:200],
        }
        if not any(out.values()):
            raise ValueError("Set at least one country, sector, group or victim name: otherwise every victim would alert")
        return out
    terms = _strs(spec.get("terms"))
    if not terms:
        raise ValueError("Add at least one CVE, vendor or product")
    return {"terms": terms}


# --- matching ---------------------------------------------------------------------


class Matcher:
    """One watch, compiled. entity_index(article) -> set of entity ids (cached by the caller)."""

    def __init__(self, kind: str, spec: dict, entity_index: Callable[[dict], frozenset[str]]):
        self.kind, self.spec, self.index = kind, spec, entity_index
        self.query = parse(spec["q"]) if kind == "query" else None
        self.cats = {c.lower() for c in spec.get("categories", [])}
        ent = entities.BY_ID.get(spec.get("entity", ""))
        self.rl_groups = {g.lower() for g in ent.rl_groups} if ent else set()
        self.victim_q = re.compile(term_to_regex(spec["q"]) or re.escape(spec["q"]), re.I) if spec.get("q") and kind == "ransom" else None
        self.kev_terms = [(t.upper(), re.compile(term_to_regex(t) or re.escape(t), re.I)) for t in spec.get("terms", [])]
        self.fulltext = bool(spec.get("fulltext")) and kind in ("query", "entity")

    @property
    def uses_articles(self) -> bool:
        return self.kind in ("query", "entity")

    @property
    def uses_victims(self) -> bool:
        return self.kind == "ransom" or bool(self.rl_groups)

    def article(self, a: dict) -> bool:
        return self.article_hit(a) is not None

    def article_hit(self, a: dict) -> str | None:
        """'summary' when the headline or summary matches, 'full text' when only the story's text does."""
        if self.kind == "query":
            if self.cats and a["category"].lower() not in self.cats:
                return None
            if self.query.match(a["title"], f"{a['title']}\n{a['summary']}"):
                return "summary"
            body = self._body(a)
            return "full text" if body and self.query.match(a["title"], f"{a['title']}\n{a['summary']}\n{body}") else None
        if self.kind != "entity":
            return None
        if self.spec["entity"] in self.index(a):
            return "summary"
        body = self._body(a)
        return "full text" if body and self.spec["entity"] in entities.MATCHER.find(body, a.get("source", "")) else None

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
    if m.uses_articles:
        if seen_since:
            rows = db.query(_ARTICLES + "a.fetched >= ? AND a.published >= ?", (seen_since, _iso(now - timedelta(days=NEW_ARTICLE_DAYS))))
        else:
            rows = db.query(_ARTICLES + "a.published >= ?", (_iso(now - timedelta(days=days)),))
        for a in map(dict, rows):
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
            before = c.total_changes
            c.executemany(
                "INSERT OR IGNORE INTO alerts(watch_id, ref, title, link, source, detail, happened, created) VALUES(?,?,?,?,?,?,?,?)",
                [(w["id"], h["ref"], h["title"], h["link"], h["source"], h["detail"], h["happened"], started) for h in hits],
            )
            new += c.total_changes - before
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
        before = c.total_changes
        c.executemany(
            "INSERT OR IGNORE INTO alerts(watch_id, ref, title, link, source, detail, happened, created) VALUES(?,?,?,?,?,?,?,?)",
            [(wid, h["ref"], h["title"], h["link"], h["source"], h["detail"], h["happened"], now) for h in hits])
        return c.total_changes - before


# --- details for the inbox ------------------------------------------------------------

SNIPPET = 220
_URLS = re.compile(r"\bhttps?://\S+|\bwww\.\S+", re.I)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_TAGS = re.compile(r"<[^>]+>")


def _highlighters(kind: str, spec: dict) -> list[re.Pattern]:
    """What made the watch fire, as regexes to mark in the text."""
    if kind == "query":
        try:
            return [t.rx for t in _walk(parse(spec["q"]), False) if t]
        except (QueryError, KeyError):
            return []
    if kind == "entity":
        e = entities.BY_ID.get(spec.get("entity", ""))
        return [re.compile(rx, re.I) for rx in (term_to_regex(t) for t in (e.terms if e else [])) if rx]
    return []


def _snippet(text: str, rxs: list[re.Pattern], size: int = SNIPPET) -> list[dict]:
    """About `size` characters around the first hit, as [{"t": text, "m": is_hit}] (no HTML)."""
    text = re.sub(r"\s+", " ", _URLS.sub(" ", _TAGS.sub(" ", text or ""))).strip()
    if not text:
        return []
    hits = sorted({(m.start(), m.end()) for rx in rxs for m in rx.finditer(text) if m.end() > m.start()})
    start = 0
    if hits and hits[0][0] > 60:  # start shortly before the hit, so it is visible even on a phone
        start = text.rfind(" ", 0, hits[0][0] - 50) + 1
    end = min(len(text), start + size)
    if end < len(text):
        end = text.rfind(" ", start, end) if text.rfind(" ", start, end) > start else end
    out, pos = [], start
    if start > 0:
        out.append({"t": "…", "m": False})
    for a, b in hits:
        if a < pos or b > end:
            continue
        if a > pos:
            out.append({"t": text[pos:a], "m": False})
        out.append({"t": text[a:b], "m": True})
        pos = b
    if pos < end:
        out.append({"t": text[pos:end], "m": False})
    if end < len(text):
        out.append({"t": " …", "m": False})
    return out


def details(db: Database, alerts: list[dict], entity_index: Callable[[dict], frozenset[str]]) -> None:
    """Add `info` to each alert: why it fired and the facts that matter, so the inbox can be
    read without opening every item. Read-only; computed when the inbox is shown."""
    specs = {w["id"]: (w["kind"], json.loads(w["spec"])) for w in db.query("SELECT id, kind, spec FROM watches")}
    marks: dict[int, list[re.Pattern]] = {}
    kev = {r["cve"] for r in db.query("SELECT cve FROM kev")}
    group_entity = {g.lower(): e for e in entities.ENTITIES for g in e.rl_groups}
    for a in alerts:
        kind, spec = specs.get(a["watch_id"], ("", {}))
        ref = a["ref"]
        info: dict[str, Any] = {}
        if ref.startswith("rv:"):
            v = db.one("SELECT * FROM ransom_victims WHERE id = ?", (ref[3:],))
            if v:
                e = group_entity.get(v["grp"].lower())
                info = {"type": "victim", "victim": v["victim"], "domain": v["domain"], "country": v["country"], "sector": v["sector"],
                        "group": v["grp"], "group_entity": e.id if e else None, "group_name": e.name if e else v["grp"],
                        "discovered": v["discovered"], "snippet": _snippet(v["description"], [])}
        elif ref.startswith("kev:"):
            k = db.one("SELECT * FROM kev WHERE cve = ?", (ref[4:],))
            if k:
                ep = db.one("SELECT score, percentile FROM epss WHERE cve = ?", (k["cve"],))
                info = {"type": "kev", "cve": k["cve"], "vendor": k["vendor"], "product": k["product"], "name": k["name"],
                        "added": k["date_added"], "due": k["due_date"], "ransomware": (k["ransomware"] or "").lower() == "known",
                        "epss": dict(ep) if ep else None}
        else:
            art = db.one("SELECT a.id, a.title, a.summary, a.content, f.name AS source FROM articles a JOIN feeds f ON f.id = a.feed_id WHERE a.id = ?", (ref,))
            if art:
                art = dict(art)
                if a["watch_id"] not in marks:
                    marks[a["watch_id"]] = _highlighters(kind, spec)
                rxs = marks[a["watch_id"]]
                in_full = "full text" in (a.get("detail") or "")
                text = art["summary"]
                if in_full and art["content"] and not any(rx.search(f"{art['title']} {art['summary']}") for rx in rxs):
                    text = art["content"][:FULLTEXT_CHARS]
                own = spec.get("entity") if kind == "entity" else None
                names = [entities.BY_ID[i] for i in entity_index(art) if i != own and i in entities.BY_ID]
                names.sort(key=lambda e: (["actor", "ransomware", "malware", "product"].index(e.type) if e.type in ("actor", "ransomware", "malware", "product") else 9, e.name))
                cves = sorted({c.upper() for c in _CVE.findall(f"{art['title']} {art['summary']} {text if in_full else ''}")})
                info = {"type": "article", "snippet": _snippet(text, rxs), "from_full_text": in_full,
                        "title_marks": [s for s in _snippet(art["title"], rxs, 1000)] if rxs else [],
                        "names": [{"id": e.id, "name": e.name, "type": e.type} for e in names[:6]],
                        "cves": [{"id": c, "kev": c in kev} for c in cves[:5]]}
        a["info"] = info


def fulltext_candidates(db: Database) -> list[dict]:
    """New articles whose page should be read before the watches run: only when a watch asks for
    full text, only stories it could still alert on, each page once."""
    want = []
    for w in db.query("SELECT kind, spec, checked FROM watches WHERE enabled = 1 AND kind IN ('query', 'entity')"):
        spec = json.loads(w["spec"])
        if spec.get("fulltext"):
            want.append((w["checked"], {c.lower() for c in spec.get("categories", [])} if w["kind"] == "query" else set()))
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
        "WHERE a.created > ? AND a.read = 0 AND w.enabled = 1 ORDER BY a.id DESC LIMIT 20", (since,))
    return [dict(r) for r in rows]


def export(db: Database) -> list[dict]:
    return [{"name": r["name"], "kind": r["kind"], "spec": json.loads(r["spec"]), "enabled": bool(r["enabled"])}
            for r in db.query("SELECT * FROM watches ORDER BY id")]


def create(db: Database, name: str, kind: str, spec: dict, enabled: bool = True) -> int:
    spec = clean_spec(kind, spec)
    now = _iso(_now())
    with db.tx() as c:
        return c.execute("INSERT INTO watches(name, kind, spec, enabled, created, checked) VALUES(?,?,?,?,?,?)",
                         (name.strip()[:120] or kind, kind, json.dumps(spec), int(enabled), now, now)).lastrowid


# --- API ----------------------------------------------------------------------------


def router(db: Database, entity_index: Callable[[dict], frozenset[str]]) -> APIRouter:
    r = APIRouter()

    def _row(w) -> dict:
        n = db.one("SELECT COUNT(*) AS total, COALESCE(SUM(read = 0), 0) AS unread FROM alerts WHERE watch_id = ?", (w["id"],))
        return {"id": w["id"], "name": w["name"], "kind": w["kind"], "spec": json.loads(w["spec"]), "enabled": bool(w["enabled"]),
                "created": w["created"], "checked": w["checked"], "total": n["total"], "unread": n["unread"]}

    def _get(wid: int):
        w = db.one("SELECT * FROM watches WHERE id = ?", (wid,))
        if not w:
            raise HTTPException(404, "watch not found")
        return w

    def _bad(exc: Exception) -> HTTPException:
        return HTTPException(400, str(exc))

    @r.get("/api/watches")
    def list_watches():
        return {"watches": [_row(w) for w in db.query("SELECT * FROM watches ORDER BY name COLLATE NOCASE")], "unread": unread(db)}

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
        sets, params = [], []
        if "name" in body:
            sets.append("name = ?")
            params.append(str(body["name"]).strip()[:120] or w["name"])
        if "enabled" in body:
            sets.append("enabled = ?")
            params.append(int(bool(body["enabled"])))
            if body["enabled"] and not w["enabled"]:  # don't flood with what came in while it was off
                sets.append("checked = ?")
                params.append(_iso(_now()))
        if "spec" in body or "kind" in body:
            try:
                kind = str(body.get("kind") or w["kind"])
                spec = clean_spec(kind, body.get("spec") or json.loads(w["spec"]))
            except ValueError as exc:
                raise _bad(exc) from None
            sets += ["kind = ?", "spec = ?"]
            params += [kind, json.dumps(spec)]
        if sets:
            with db.tx() as c:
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
            m = Matcher(kind, clean_spec(kind, body.get("spec") or {}), entity_index)
        except ValueError as exc:
            raise _bad(exc) from None
        hits = find(db, m)
        return {"days": PREVIEW_DAYS, "count": len(hits), "items": hits[:25]}

    @r.get("/api/alerts")
    def list_alerts(watch: int | None = None, unread_only: bool = False, limit: int = 200):
        where, params = ["w.enabled = 1"], []
        if watch:
            where, params = ["a.watch_id = ?"], [watch]
        if unread_only:
            where.append("a.read = 0")
        rows = db.query(
            "SELECT a.*, w.name AS watch, w.kind, (SELECT 1 FROM articles x WHERE x.id = a.ref) AS article "
            f"FROM alerts a JOIN watches w ON w.id = a.watch_id WHERE {' AND '.join(where)} "
            "ORDER BY a.created DESC, a.happened DESC LIMIT ?", (*params, max(1, min(limit, 1000))))
        items = [dict(x) | {"read": bool(x["read"]), "article": bool(x["article"])} for x in rows]
        details(db, items, entity_index)
        return {"items": items, "unread": unread(db)}

    @r.post("/api/alerts/read")
    def mark_read(body: dict = Body(...)):
        read = int(bool(body.get("read", True)))
        with db.tx() as c:
            if body.get("ids"):
                ids = [int(i) for i in body["ids"]][:1000]
                c.execute(f"UPDATE alerts SET read = ? WHERE id IN ({','.join('?' * len(ids))})", (read, *ids))
            elif body.get("watch"):
                c.execute("UPDATE alerts SET read = ? WHERE watch_id = ?", (read, int(body["watch"])))
            elif body.get("all"):
                c.execute("UPDATE alerts SET read = ?", (read,))
        return {"unread": unread(db)}

    return r
