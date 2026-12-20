"""Watches: alerts for what keyword lists can't see, in one inbox.

Kinds and their spec (JSON):
  ransom  {"countries": [...], "groups": [...], "q": "..."}   new ransomware leak-site victims
  kev     {"terms": [...]}                                    CVEs, vendors or products added to CISA KEV

Stories in the news are covered by keyword lists (High lists also raise desktop alerts).
Older versions also had text, query-builder and actor watches; those are removed when the
database opens. Saved ransomware watches may still carry "sectors" from the old
ransomware.live API: they keep matching victims stored with a sector.

A watch only alerts on items first seen after it was created (`checked`): it never floods
the inbox with history. "Test" shows what it would have found in the last 30 days.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Body, HTTPException

from .db import Database
from .matching import term_to_regex

KINDS = ("ransom", "kev")
NEW_ENTRY_DAYS = 14    # a leak-site post or KEV addition older than this is not news
PREVIEW_DAYS = 30
KEEP_READ_DAYS = 90
BACKFILL_DAYS = 7


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat()


def _strs(v: Any, limit: int = 50) -> list[str]:
    items = v if isinstance(v, list) else re.split(r"[,\n]", str(v or ""))
    return [str(x).strip()[:120] for x in items if str(x).strip()][:limit]


def clean_spec(kind: str, spec: dict) -> dict:
    """Validate a watch; raises ValueError with a readable message."""
    if kind == "ransom":
        out = {
            "countries": sorted({c.upper()[:2] for c in _strs(spec.get("countries")) if len(c) >= 2}),
            "groups": [g.lower() for g in _strs(spec.get("groups"))],
            "q": str(spec.get("q") or "").strip()[:200],
        }
        sectors = _strs(spec.get("sectors"))
        if sectors:
            out["sectors"] = sectors
        if not any(out.values()):
            raise ValueError("Set at least one country, group or victim name: otherwise every victim would alert")
        return out
    if kind == "kev":
        terms = _strs(spec.get("terms"))
        if not terms:
            raise ValueError("Add at least one CVE, vendor or product")
        return {"terms": terms}
    raise ValueError("Watches are for ransomware victims and CISA KEV additions; use a keyword list for news")


class Matcher:
    """One watch, compiled."""

    def __init__(self, kind: str, spec: dict, *_):
        if kind not in KINDS:
            raise ValueError(f"unknown watch kind: {kind}")
        self.kind, self.spec = kind, spec
        self.victim_q = re.compile(term_to_regex(spec["q"]) or re.escape(spec["q"]), re.I) if spec.get("q") else None
        self.kev_terms = [(t.upper(), re.compile(term_to_regex(t) or re.escape(t), re.I)) for t in spec.get("terms", [])]

    def victim(self, v: dict) -> bool:
        s = self.spec
        if s.get("countries") and v["country"] not in s["countries"]:
            return False
        if s.get("sectors") and v["sector"].lower() not in {x.lower() for x in s["sectors"]}:
            return False
        if s.get("groups") and v["grp"].lower() not in s["groups"]:
            return False
        return not self.victim_q or bool(self.victim_q.search(f"{v['victim']} {v['domain']}"))

    def kev(self, k: dict) -> bool:
        hay = f"{k['vendor'] or ''} {k['product'] or ''} {k['name'] or ''}"
        return any(t == k["cve"] or rx.search(hay) for t, rx in self.kev_terms)


def _victim_alert(v: dict) -> dict:
    where = " · ".join(x for x in (v["country"], v["sector"]) if x)
    return {"ref": f"rv:{v['id']}", "title": f"{v['victim']} — {v['grp']}", "link": v["url"],
            "source": "Ransomware leak site", "detail": where, "happened": v["discovered"]}


def _kev_alert(k: dict) -> dict:
    return {"ref": f"kev:{k['cve']}", "title": f"{k['cve']} added to CISA KEV: {k['name'] or ''}".strip(),
            "link": f"https://nvd.nist.gov/vuln/detail/{k['cve']}", "source": "CISA KEV",
            "detail": " ".join(x for x in (k["vendor"], k["product"]) if x), "happened": k["date_added"] or ""}


def find(db: Database, m: Matcher, *, seen_since: str | None = None, days: int = PREVIEW_DAYS) -> list[dict]:
    """Hits as alert dicts, newest first. seen_since: only items first seen after it (live run);
    otherwise everything from the last `days` (the Test preview)."""
    now = _now()
    if m.kind == "ransom":
        if seen_since:
            rows = db.query("SELECT * FROM ransom_victims WHERE seen != '' AND seen >= ? AND discovered >= ?",
                            (seen_since, _iso(now - timedelta(days=NEW_ENTRY_DAYS))))
        else:
            rows = db.query("SELECT * FROM ransom_victims WHERE discovered >= ?", (_iso(now - timedelta(days=days)),))
        hits = [_victim_alert(v) for v in map(dict, rows) if m.victim(v)]
    else:
        if seen_since:
            rows = db.query("SELECT * FROM kev WHERE seen != '' AND seen >= ? AND date_added >= ?",
                            (seen_since, (now - timedelta(days=NEW_ENTRY_DAYS)).date().isoformat()))
        else:
            rows = db.query("SELECT * FROM kev WHERE date_added >= ?", ((now - timedelta(days=days)).date().isoformat(),))
        hits = [_kev_alert(k) for k in map(dict, rows) if m.kev(k)]
    hits.sort(key=lambda x: x["happened"], reverse=True)
    return hits


def run(db: Database, *_) -> int:
    """After a refresh: put new hits of every enabled watch into the inbox. Returns how many."""
    started = _iso(_now())
    new = 0
    for w in db.query("SELECT * FROM watches WHERE enabled = 1"):
        try:
            m = Matcher(w["kind"], json.loads(w["spec"]))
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


def backfill(db: Database, wid: int, *_, days: int = BACKFILL_DAYS) -> int:
    """On request only: put the watch's matches from the last `days` into the inbox, so a new
    watch shows what it catches right away. Ones already there are skipped."""
    w = db.one("SELECT * FROM watches WHERE id = ?", (wid,))
    if not w:
        return 0
    hits = find(db, Matcher(w["kind"], json.loads(w["spec"])), days=max(1, min(days, PREVIEW_DAYS)))
    now = _iso(_now())
    with db.tx() as c:
        inserted = c.executemany(
            "INSERT OR IGNORE INTO alerts(watch_id, ref, title, link, source, detail, happened, created) VALUES(?,?,?,?,?,?,?,?)",
            [(wid, h["ref"], h["title"], h["link"], h["source"], h["detail"], h["happened"], now) for h in hits])
        return inserted.rowcount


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


def create(db: Database, name: str, kind: str, spec: dict, enabled: bool = True) -> int:
    spec = clean_spec(kind, spec)
    with db.tx() as c:
        return insert_watch(c, name, kind, spec, enabled)


def insert_watch(c, name, kind, spec, enabled):
    """Insert a cleaned spec within the caller's transaction."""
    now = _iso(_now())
    return c.execute("INSERT INTO watches(name, kind, spec, enabled, created, checked) VALUES(?,?,?,?,?,?)",
                     (name.strip()[:120] or kind, kind, json.dumps(spec), int(enabled), now, now)).lastrowid


# --- API ----------------------------------------------------------------------------


def router(db: Database) -> APIRouter:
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
            added = backfill(db, wid, days=int((body or {}).get("days") or BACKFILL_DAYS))
        except ValueError as exc:
            raise _bad(exc) from None
        return {"added": added, "watch": _row(_get(wid))}

    @r.post("/api/watches/preview")
    def preview(body: dict = Body(...)):
        try:
            kind = str(body.get("kind"))
            m = Matcher(kind, clean_spec(kind, body.get("spec") or {}))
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
        details(db, hits_info := [dict(x, watch_id=0, ref=x["ref"]) for x in hits[:25]], spec_for={0: (kind, m.spec)})
        return {"days": PREVIEW_DAYS, "count": len(hits), "items": hits_info, "per_day": per_day,
                "sources": len({x["source"] for x in hits})}

    from .inbox import register
    register(r, db)
    return r


def details(*args, **kwargs):
    from .explanations import details as explain
    return explain(*args, **kwargs)
