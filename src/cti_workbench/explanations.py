"""Watch match explanations for preview and inbox."""
import json
import re
from typing import Any, Callable

from .db import Database
from .catalog import DEFAULT
from .matching import term_to_regex
from .watches import victim_terms, victim_regex, Matcher, _CVE, FULLTEXT_CHARS, builder_rows, parse, _walk, QueryError, Term


# --- details for the inbox ------------------------------------------------------------

SNIPPET = 220
_URLS = re.compile(r"\bhttps?://\S+|\bwww\.\S+", re.I)
_TAGS = re.compile(r"<[^>]+>")


def _highlighters(kind: str, spec: dict, db: Database | None = None, *, title=True) -> list[re.Pattern]:
    """What made the watch fire, as regexes to mark in the text."""
    if kind == "builder":
        out, lists = [], []
        for r in builder_rows(spec):
            if r["op"] != "any":
                continue
            for it in r["items"]:
                if it["t"] == "word":
                    out.append(re.compile(term_to_regex(it["q"]), re.I))
                elif it["t"] == "list":
                    lists.append(it["id"])
        if lists and db is not None:
            for row in db.query(f"SELECT terms FROM keyword_lists WHERE id IN ({','.join('?' * len(lists))})", tuple(lists)):
                out += [re.compile(rx, re.I) for rx in (term_to_regex(t) for t in json.loads(row["terms"] or "[]")) if rx]
        return out
    if kind == "query":
        try:
            return [t.rx for t in _walk(parse(spec["q"]), False) if t and (title or not t.title_only)]
        except (QueryError, KeyError):
            return []
    return []


def _context_marks(kind, spec, source, kev, catalog=DEFAULT):
    items = [it for r in builder_rows(spec) if r["op"] == "any" for it in r["items"]]
    ids = {it["id"] for it in items if it["t"] == "entity"}
    if kind == "entity":
        ids.add(spec["entity"])
    for it in items:
        if it["t"] == "collection":
            ids.update(catalog.collections.get(it["name"], set()))
    types = {it["type"] for it in items if it["t"] == "type"}
    cves = [it for it in items if it["t"] == "cve"]

    def spans(text):
        if ids or types:
            for eid, match in catalog.matcher.matches(text, source):
                if eid in ids or catalog.by_id[eid].type in types:
                    yield match.span()
        if cves:
            for match in _CVE.finditer(text):
                if any(not it["kev"] for it in cves) or match.group().upper() in kev:
                    yield match.span()
    return spans


def _snippet(text: str, rxs: list[re.Pattern], size: int = SNIPPET, extra=None) -> list[dict]:
    """About `size` characters around the first hit, as [{"t": text, "m": is_hit}] (no HTML)."""
    text = re.sub(r"\s+", " ", _URLS.sub(" ", _TAGS.sub(" ", text or ""))).strip()
    if not text:
        return []
    spans = {m.span() for rx in rxs for m in rx.finditer(text) if m.end() > m.start()}
    if extra:
        spans.update(extra(text))
    hits = sorted(spans)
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


def matched_terms(node, title, text, negative=False):
    """Descend only into branches contributing to the Boolean result."""
    if node.match(title, text) == negative:
        return
    if isinstance(node, Term):
        if not negative:
            yield node
        return
    for child in node.args:
        yield from matched_terms(child, title, text, negative ^ (node.op == "not"))


def details(db: Database, alerts: list[dict], entity_index: Callable[[dict], frozenset[str]], spec_for: dict | None = None) -> None:
    """Add `info` to each alert: why it fired and the facts that matter, so the inbox can be
    read without opening every item. Read-only; computed when the inbox is shown.
    spec_for: {watch_id: (kind, spec)} for a watch that isn't saved yet (the editor's preview)."""
    specs = spec_for or {w["id"]: (w["kind"], json.loads(w["spec"])) for w in db.query("SELECT id, kind, spec FROM watches")}
    if not alerts:
        return
    marks, matchers = {}, {}
    articles = {}
    for full in (False, True):
        refs = set()
        for alert in alerts:
            spec = specs.get(alert["watch_id"], ("", {}))[1]
            needs_body = bool(spec.get("fulltext") or spec.get("where") == "full" or "full text" in (alert.get("detail") or ""))
            if needs_body == full and not alert["ref"].startswith(("rv:", "kev:")):
                refs.add(alert["ref"])
        if refs:
            content = "substr(a.content,1,120000)" if full else "NULL"
            rows = db.query(f"SELECT a.id,a.title,a.summary,{content} AS content,f.category,f.name AS source "
                            f"FROM articles a JOIN feeds f ON f.id=a.feed_id WHERE a.id IN ({','.join('?'*len(refs))})", tuple(refs))
            articles.update({r["id"]: dict(r) for r in rows})
    kev = {r["cve"] for r in db.query("SELECT cve FROM kev")}
    catalog = db.catalog
    group_entity = {g.lower(): e for e in catalog.active for g in e.rl_groups}
    for a in alerts:
        kind, spec = specs.get(a["watch_id"], ("", {}))
        ref = a["ref"]
        info: dict[str, Any] = {}
        if ref.startswith("rv:"):
            v = db.one("SELECT * FROM ransom_victims WHERE id = ?", (ref[3:],))
            if v:
                e = group_entity.get(v["grp"].lower())
                conditions = [v[field] for key, field in (("groups","grp"), ("sectors","sector"), ("countries","country")) if spec.get(key)]
                if kind == "entity":
                    conditions.append(v["grp"])
                hay = f"{v['victim']} {v['domain']}"
                conditions += [t for t in victim_terms(spec.get("q")) if victim_regex(t).search(hay)]
                info = {"type": "victim", "conditions": conditions, "location": "Leak site", "victim": v["victim"], "domain": v["domain"], "country": v["country"], "sector": v["sector"],
                        "group": v["grp"], "group_entity": e.id if e else None, "group_name": e.name if e else v["grp"],
                        "discovered": v["discovered"], "snippet": _snippet(v["description"], [])}
        elif ref.startswith("kev:"):
            k = db.one("SELECT * FROM kev WHERE cve = ?", (ref[4:],))
            if k:
                ep = db.one("SELECT score, percentile FROM epss WHERE cve = ?", (k["cve"],))
                hay = " ".join(k[key] or "" for key in ("vendor", "product", "name"))
                conditions = [term for term in spec.get("terms", []) if term.upper() == k["cve"]
                              or re.search(term_to_regex(term) or re.escape(term), hay, re.I)]
                info = {"type": "kev", "conditions": conditions, "location": "CISA KEV", "cve": k["cve"], "vendor": k["vendor"], "product": k["product"], "name": k["name"],
                        "added": k["date_added"], "due": k["due_date"], "ransomware": (k["ransomware"] or "").lower() == "known",
                        "epss": dict(ep) if ep else None}
        else:
            art = articles.get(ref)
            if art:
                if kind == "builder" and spec.get("groups"):
                    if a["watch_id"] not in matchers:
                        matchers[a["watch_id"]] = Matcher(kind, spec, entity_index).prepare(db)
                    matcher = matchers[a["watch_id"]]
                    text = art["title"]
                    ents = catalog.matcher.find(text, art["source"])
                    if spec["where"] != "title":
                        text += "\n" + art["summary"]
                        ents = set(entity_index(art))
                        if body := matcher._body(art):
                            text += "\n" + body
                            ents.update(catalog.matcher.find(body, art["source"]))
                    cves = set(map(str.upper, _CVE.findall(text)))
                    spec = spec | {"groups": [g for g in spec["groups"] if all(
                        any(matcher._item(i, text, ents, cves) for i in row["items"]) for row in g)]}
                    marks.pop(a["watch_id"], None)
                if kind == "query":
                    text = art["title"] + "\n" + art["summary"]
                    if spec.get("fulltext") and art["content"]:
                        text += "\n" + art["content"]
                    terms = list(matched_terms(parse(spec["q"]), art["title"], text))
                    marks[a["watch_id"]] = [t.rx for t in terms], [t.rx for t in terms if not t.title_only]
                if a["watch_id"] not in marks:
                    title_rx = _highlighters(kind, spec, db)
                    body_rx = _highlighters(kind, spec, db, title=False) if kind == "query" else title_rx
                    marks[a["watch_id"]] = title_rx, body_rx
                title_rx, rxs = marks[a["watch_id"]]
                in_full = "full text" in (a.get("detail") or "")
                text = art["summary"]
                if in_full and art["content"]:
                    text = art["content"][:FULLTEXT_CHARS]
                extra = _context_marks(kind, spec, art["source"], kev, catalog)
                title_marks = _snippet(art["title"], title_rx, 1000, extra)
                if spec.get("where") == "title":
                    rxs, extra = [], None
                own = spec.get("entity") if kind == "entity" else None
                names = [catalog.by_id[i] for i in entity_index(art) if i != own and i in catalog.by_id]
                names.sort(key=lambda e: (["actor", "ransomware", "malware", "product"].index(e.type) if e.type in ("actor", "ransomware", "malware", "product") else 9, e.name))
                cves = sorted({c.upper() for c in _CVE.findall(f"{art['title']} {art['summary']} {text if in_full else ''}")})
                snippet = _snippet(text, rxs, extra=extra)
                fields = [("Headline", title_marks)]
                if spec.get("where") != "title":
                    fields.append(("Summary", _snippet(art["summary"], rxs, extra=extra) if in_full else snippet))
                if in_full:
                    fields.append(("Full text", snippet))
                terms = list(dict.fromkeys(p["t"] for _, parts in fields for p in parts if p["m"]))
                location = " + ".join(label for label, parts in fields if any(p["m"] for p in parts))
                location = location or ("Full text" if in_full else "Feed")
                info = {"type": "article", "conditions": terms, "location": location, "snippet": snippet, "from_full_text": in_full,
                        "title_marks": title_marks,
                        "names": [{"id": e.id, "name": e.name, "type": e.type} for e in names[:6]],
                        "cves": [{"id": c, "kev": c in kev} for c in cves[:5]]}
        a["info"] = info


