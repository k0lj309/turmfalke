"""FastAPI app: JSON API + the single-page UI. Runs on localhost only."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import threading
import webbrowser
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import fetcher, ioc
from .settings import DEFAULTS as SETTING_DEFAULTS, LOOKUP_TYPES, get_settings, update_settings
from .db import Database
from .matching import KeywordList, find_matches, group_duplicates, score

log = logging.getLogger("cti_workbench")
STATIC = Path(__file__).parent / "static"
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = Path(os.environ.get("CTIWB_DB", PROJECT_ROOT / "data" / "workbench.db"))
KEV_BONUS = 50
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def _keyword_lists(db: Database, enabled_only: bool = True) -> list[KeywordList]:
    rows = db.query(
        "SELECT * FROM keyword_lists" + (" WHERE enabled = 1" if enabled_only else "") + " ORDER BY position, id"
    )
    return [
        KeywordList(r["id"], r["name"], r["color"], r["priority"], json.loads(r["terms"])).compile()
        for r in rows
    ]


def _bool(v: Any) -> bool:
    return str(v).lower() in ("1", "true", "yes", "on")


def create_app(db_path: Path | str = DEFAULT_DB, background: bool = True, refresh_minutes: int | None = None) -> FastAPI:
    db = Database(db_path)
    if refresh_minutes is not None:
        update_settings(db, {"refresh_minutes": refresh_minutes})
    cfg = lambda: get_settings(db)  # noqa: E731 - always read fresh, the admin page can change it
    wake = asyncio.Event()
    state: dict[str, Any] = {"refreshing": False, "last_result": None}
    refresh_lock = asyncio.Lock()

    async def do_refresh(feed_id: int | None = None) -> dict:
        async with refresh_lock:
            state["refreshing"] = True
            try:
                result = await fetcher.refresh_all(db, feed_id, keep_days=cfg()["retention_days"])
                state["last_result"] = result
                return result
            finally:
                state["refreshing"] = False

    async def loop() -> None:
        while True:
            try:
                await do_refresh()
            except Exception:
                log.exception("background refresh failed")
            try:  # sleep until the interval passes or the admin page changes it
                await asyncio.wait_for(wake.wait(), timeout=cfg()["refresh_minutes"] * 60)
            except asyncio.TimeoutError:
                pass
            wake.clear()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        task = asyncio.create_task(loop()) if background else None
        yield
        if task:
            task.cancel()

    app = FastAPI(title="CTI Workbench", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.db = db
    # Blocks DNS-rebinding: only requests addressed to localhost are served.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])

    @app.middleware("http")
    async def require_header_for_writes(request: Request, call_next):
        # A custom header forces a CORS preflight, so other websites open in your
        # browser cannot change data in this app.
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("x-ctiwb") != "1":
            return JSONResponse({"detail": "missing X-CTIWB header"}, status_code=403)
        return await call_next(request)

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})

    # --- articles -------------------------------------------------------------

    def _load_articles(
        days: float,
        feed: int | None,
        category: str | None,
        q: str | None,
        unread: bool,
        starred: bool,
        since_fetched: str | None = None,
    ) -> list[dict]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        where = ["a.published >= ?", "f.enabled = 1"]
        params: list[Any] = [cutoff]
        if feed:
            where.append("a.feed_id = ?")
            params.append(feed)
        if category:
            where.append("f.category = ?")
            params.append(category)
        if unread:
            where.append("a.read = 0")
        if starred:
            where.append("a.starred = 1")
        if since_fetched:
            where.append("a.fetched > ?")
            params.append(since_fetched)
        if q:
            for word in q.split():
                where.append("(a.title LIKE ? OR a.summary LIKE ? OR a.note LIKE ?)")
                like = f"%{word}%"
                params += [like, like, like]
        rows = db.query(
            "SELECT a.id, a.title, a.link, a.summary, a.published, a.fetched, a.read, a.starred, a.note, "
            "a.feed_id, f.name AS source, f.category FROM articles a JOIN feeds f ON f.id = a.feed_id "
            f"WHERE {' AND '.join(where)} ORDER BY a.published DESC LIMIT 6000",
            params,
        )
        return [dict(r) for r in rows]

    def _annotate(items: list[dict], lists: list[KeywordList]) -> None:
        by_id = {kl.id: kl for kl in lists}
        all_cves: set[str] = set()
        for it in items:
            text = f"{it['title']}\n{it['summary']}"
            it["matches"] = find_matches(text, lists)
            it["score"] = score(it["matches"], it["title"], by_id)
            it["cves"] = sorted({c.upper() for c in CVE_RE.findall(text)})
            all_cves.update(it["cves"])
            it["read"] = bool(it["read"])
            it["starred"] = bool(it["starred"])
        kev = fetcher.kev_info(db, list(all_cves))
        for it in items:
            it["kev"] = [c for c in it["cves"] if c in kev]
            if it["kev"]:
                it["score"] += KEV_BONUS
            # 3 = high (high-priority list or KEV CVE), 2 = medium, 1 = low, 0 = no match
            it["tier"] = 3 if it["kev"] else max((m["priority"] for m in it["matches"]), default=0)

    @app.get("/api/articles")
    def list_articles(
        days: float = 3,
        list: str = "all",  # noqa: A002 - query param name
        feed: int | None = None,
        category: str | None = None,
        q: str | None = None,
        unread: bool = False,
        starred: bool = False,
        sort: str = "priority",
        group: bool = True,
        limit: int = 400,
    ):
        days = max(0.1, min(days, 60))
        lists = _keyword_lists(db)
        items = _load_articles(days, feed, category, q, unread, starred)
        _annotate(items, lists)

        day_ago = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        counts: dict[str, int] = {}

        def bump(key: str, it: dict) -> None:
            counts[key] = counts.get(key, 0) + 1
            if not it["read"]:
                counts[f"u:{key}"] = counts.get(f"u:{key}", 0) + 1

        for key in ["all", "matched", "kev", "high", "starred", "today", "unmatched"] + [str(kl.id) for kl in lists]:
            counts[key] = counts[f"u:{key}"] = 0
        for it in items:
            bump("all", it)
            bump("matched" if (it["matches"] or it["kev"]) else "unmatched", it)
            if it["kev"]:
                bump("kev", it)
            if it["tier"] == 3:
                bump("high", it)
            if it["starred"]:
                bump("starred", it)
            if it["published"] >= day_ago:
                bump("today", it)
            for m in it["matches"]:
                bump(str(m["list_id"]), it)
        counts["unread"] = counts["u:all"]

        if list == "matched":
            items = [i for i in items if i["matches"] or i["kev"]]
        elif list == "unmatched":
            items = [i for i in items if not i["matches"] and not i["kev"]]
        elif list == "kev":
            items = [i for i in items if i["kev"]]
        elif list == "high":
            items = [i for i in items if i["tier"] == 3]
        elif list.isdigit():
            lid = int(list)
            items = [i for i in items if any(m["list_id"] == lid for m in i["matches"])]

        if sort == "newest":
            items.sort(key=lambda i: i["published"], reverse=True)
        else:
            items.sort(key=lambda i: (i["score"], i["published"]), reverse=True)

        if group:
            c = cfg()
            items = group_duplicates(items, c["group_window_hours"], c["group_threshold"])
        else:
            for it in items:
                it["dupes"] = []
        total = len(items)
        return {"items": items[: max(1, min(limit, 2000))], "total": total, "counts": counts}

    @app.patch("/api/articles/{aid}")
    def update_article(aid: str, body: dict = Body(...)):
        sets, params = [], []
        for key in ("read", "starred"):
            if key in body:
                sets.append(f"{key} = ?")
                params.append(int(bool(body[key])))
        if "note" in body:
            sets.append("note = ?")
            params.append(str(body["note"])[:20000])
        if not sets:
            raise HTTPException(400, "nothing to update")
        with db.tx() as c:
            cur = c.execute(f"UPDATE articles SET {', '.join(sets)} WHERE id = ?", (*params, aid))
            if cur.rowcount == 0:
                raise HTTPException(404, "article not found")
        return {"ok": True}

    @app.post("/api/articles/mark-read")
    def mark_read(body: dict = Body(...)):
        ids = [str(i) for i in body.get("ids", [])][:5000]
        read = int(bool(body.get("read", True)))
        with db.tx() as c:
            c.executemany("UPDATE articles SET read = ? WHERE id = ?", [(read, i) for i in ids])
        return {"ok": True, "count": len(ids)}

    @app.get("/api/articles/{aid}/iocs")
    async def article_iocs(aid: str, full: bool = True):
        row = db.one("SELECT * FROM articles WHERE id = ?", (aid,))
        if not row:
            raise HTTPException(404, "article not found")
        text = f"{row['title']}\n{row['summary']}"
        error = None
        if full:
            content = row["content"]
            if not content:
                try:
                    content = await fetcher.fetch_article_text(row["link"])
                    with db.tx() as c:
                        c.execute("UPDATE articles SET content = ? WHERE id = ?", (content[:500000], aid))
                except Exception as exc:
                    error = f"Could not load full article ({type(exc).__name__}: {exc}); showing indicators from the summary only."[:300]
                    content = ""
            text += "\n" + (content or "")
        site = (urlparse(row["link"]).hostname or "").lower()
        exclude = {site, site.removeprefix("www.")} if site else set()
        found = ioc.extract(text, strict=cfg()["strict_article_domains"], exclude_domains=exclude)
        kev = fetcher.kev_info(db, found.get("cve", []))
        return {"iocs": found, "kev": kev, "error": error, "chars": len(text)}

    # --- toolbox --------------------------------------------------------------

    @app.post("/api/extract")
    def extract(body: dict = Body(...)):
        text = str(body.get("text", ""))[:2_000_000]
        found = ioc.extract(text, strict=_bool(body.get("strict", False)))
        return {"iocs": found, "kev": fetcher.kev_info(db, found.get("cve", []))}

    @app.get("/api/detect")
    def detect(value: str):
        return {"type": ioc.detect_type(value), "value": ioc.refang(value.strip())}

    @app.get("/api/cve")
    async def cve_info(ids: str):
        cves = [c.upper() for c in CVE_RE.findall(ids)][:100]
        kev = fetcher.kev_info(db, cves)
        epss = await fetcher.epss_for(db, cves)
        return {c: {"kev": kev.get(c), "epss": epss.get(c)} for c in cves}

    # --- digest ---------------------------------------------------------------

    @app.get("/api/digest", response_class=PlainTextResponse)
    def digest(days: float | None = None, min_priority: int | None = None, starred_only: bool = False):
        c = cfg()
        days = c["digest_days"] if days is None else days
        min_priority = c["digest_min_priority"] if min_priority is None else min_priority
        lists = _keyword_lists(db)
        items = _load_articles(max(0.1, min(days, 30)), None, None, None, False, starred_only)
        _annotate(items, lists)
        items = [
            i for i in items
            if i["kev"] or any(m["priority"] >= min_priority for m in i["matches"]) or (starred_only and i["starred"])
        ]
        items.sort(key=lambda i: (i["score"], i["published"]), reverse=True)
        items = group_duplicates(items, c["group_window_hours"], c["group_threshold"])
        today = datetime.now().strftime("%Y-%m-%d")
        out = [f"# CTI digest {today} (last {days:g} day{'s' if days != 1 else ''})", ""]
        if not items:
            out.append("_No matches._")
        sections: dict[str, list[dict]] = {}
        for it in items:
            key = it["matches"][0]["name"] if it["matches"] else "CISA KEV CVEs"
            sections.setdefault(key, []).append(it)
        for name, its in sections.items():
            out += [f"## {name} ({len(its)})", ""]
            for it in its:
                words = ", ".join(w for m in it["matches"] for w in m["words"][:4])
                extra = []
                if it["kev"]:
                    extra.append("KEV: " + ", ".join(it["kev"]))
                if words:
                    extra.append(f"matched: {words}")
                if it["dupes"]:
                    extra.append(f"+{len(it['dupes'])} more sources")
                out.append(f"- **{it['title']}** ({it['source']}, {it['published'][:10]})  ")
                out.append(f"  {it['link']}" + (f"  \n  _{'; '.join(extra)}_" if extra else ""))
                if it["note"]:
                    out.append(f"  > Note: {it['note']}")
            out.append("")
        return "\n".join(out)

    # --- feeds ----------------------------------------------------------------

    @app.get("/api/feeds")
    def feeds():
        rows = db.query(
            "SELECT f.id, f.name, f.url, f.category, f.enabled, f.last_fetch, f.last_status, f.last_error, "
            "(SELECT COUNT(*) FROM articles a WHERE a.feed_id = f.id) AS articles, "
            "(SELECT COUNT(*) FROM articles a WHERE a.feed_id = f.id AND a.read = 0) AS unread "
            "FROM feeds f ORDER BY f.category, f.name"
        )
        return [dict(r) | {"enabled": bool(r["enabled"])} for r in rows]

    @app.post("/api/feeds")
    async def add_feed(body: dict = Body(...)):
        url = str(body.get("url", "")).strip()
        if urlparse(url).scheme not in ("http", "https"):
            raise HTTPException(400, "Feed URL must start with http:// or https://")
        name = str(body.get("name") or urlparse(url).hostname or url).strip()[:120]
        category = str(body.get("category") or "News").strip()[:40]
        try:
            with db.tx() as c:
                cur = c.execute("INSERT INTO feeds(name, url, category) VALUES(?,?,?)", (name, url, category))
                fid = cur.lastrowid
        except Exception:
            raise HTTPException(409, "This feed URL is already in the list")
        result = await do_refresh(fid)
        return {"id": fid, "result": result}

    @app.patch("/api/feeds/{fid}")
    def update_feed(fid: int, body: dict = Body(...)):
        sets, params = [], []
        for key in ("name", "category", "url"):
            if key in body:
                sets.append(f"{key} = ?")
                params.append(str(body[key]).strip())
        if "enabled" in body:
            sets.append("enabled = ?")
            params.append(int(bool(body["enabled"])))
        if not sets:
            raise HTTPException(400, "nothing to update")
        with db.tx() as c:
            c.execute(f"UPDATE feeds SET {', '.join(sets)} WHERE id = ?", (*params, fid))
        return {"ok": True}

    @app.delete("/api/feeds/{fid}")
    def delete_feed(fid: int):
        with db.tx() as c:
            c.execute("DELETE FROM articles WHERE feed_id = ?", (fid,))
            c.execute("DELETE FROM feeds WHERE id = ?", (fid,))
        return {"ok": True}

    # --- keyword lists --------------------------------------------------------

    def _kl_row(r) -> dict:
        return {
            "id": r["id"], "name": r["name"], "color": r["color"], "priority": r["priority"],
            "terms": json.loads(r["terms"]), "enabled": bool(r["enabled"]), "position": r["position"],
        }

    @app.get("/api/keywords")
    def keywords():
        return [_kl_row(r) for r in db.query("SELECT * FROM keyword_lists ORDER BY position, id")]

    def _terms(v: Any) -> list[str]:
        if isinstance(v, str):
            v = v.splitlines()
        seen, out = set(), []
        for t in v or []:
            t = str(t).strip()
            if t and t.lower() not in seen:
                seen.add(t.lower())
                out.append(t[:200])
        return out[:500]

    @app.post("/api/keywords")
    def add_keywords(body: dict = Body(...)):
        name = str(body.get("name", "")).strip()[:80] or "New list"
        pos = (db.one("SELECT COALESCE(MAX(position), 0) + 1 AS p FROM keyword_lists") or {"p": 0})["p"]
        with db.tx() as c:
            cur = c.execute(
                "INSERT INTO keyword_lists(name, color, priority, terms, position) VALUES(?,?,?,?,?)",
                (
                    name,
                    str(body.get("color") or "#3b82f6")[:20],
                    int(body.get("priority") or 2),
                    json.dumps(_terms(body.get("terms"))),
                    pos,
                ),
            )
        return _kl_row(db.one("SELECT * FROM keyword_lists WHERE id = ?", (cur.lastrowid,)))

    @app.patch("/api/keywords/{kid}")
    def update_keywords(kid: int, body: dict = Body(...)):
        sets, params = [], []
        if "name" in body:
            sets.append("name = ?")
            params.append(str(body["name"]).strip()[:80])
        if "color" in body:
            sets.append("color = ?")
            params.append(str(body["color"])[:20])
        if "priority" in body:
            sets.append("priority = ?")
            params.append(max(1, min(3, int(body["priority"]))))
        if "terms" in body:
            sets.append("terms = ?")
            params.append(json.dumps(_terms(body["terms"])))
        if "enabled" in body:
            sets.append("enabled = ?")
            params.append(int(bool(body["enabled"])))
        if "position" in body:
            sets.append("position = ?")
            params.append(int(body["position"]))
        if not sets:
            raise HTTPException(400, "nothing to update")
        with db.tx() as c:
            c.execute(f"UPDATE keyword_lists SET {', '.join(sets)} WHERE id = ?", (*params, kid))
        row = db.one("SELECT * FROM keyword_lists WHERE id = ?", (kid,))
        if not row:
            raise HTTPException(404, "list not found")
        return _kl_row(row)

    @app.delete("/api/keywords/{kid}")
    def delete_keywords(kid: int):
        with db.tx() as c:
            c.execute("DELETE FROM keyword_lists WHERE id = ?", (kid,))
        return {"ok": True}

    @app.post("/api/keywords/test")
    def test_keywords(body: dict = Body(...)):
        """Preview: how many articles in the last N days would a list match?"""
        kl = KeywordList(0, "preview", "#888", 2, _terms(body.get("terms"))).compile()
        items = _load_articles(float(body.get("days", 7)), None, None, None, False, False)
        hits = [
            {"title": i["title"], "source": i["source"], "words": m[0]["words"]}
            for i in items
            if (m := find_matches(f"{i['title']}\n{i['summary']}", [kl]))
        ]
        return {"count": len(hits), "sample": hits[:15]}

    # --- status / refresh -----------------------------------------------------

    @app.post("/api/refresh")
    async def refresh():
        if state["refreshing"]:
            return {"busy": True}
        return await do_refresh()

    @app.get("/api/status")
    def status(since: str | None = None):
        out: dict[str, Any] = {
            "last_refresh": db.get_meta("last_refresh"),
            "refreshing": state["refreshing"],
            "kev_count": int(db.get_meta("kev_count") or 0),
            "kev_fetched": db.get_meta("kev_fetched"),
            "articles": db.one("SELECT COUNT(*) AS n FROM articles")["n"],
            "refresh_minutes": cfg()["refresh_minutes"],
            "alerts": [],
        }
        if since:
            c = cfg()
            lists = [kl for kl in _keyword_lists(db) if kl.priority >= c["alert_min_priority"]]
            items = _load_articles(2, None, None, None, True, False, since_fetched=since)
            _annotate(items, lists)
            out["alerts"] = [
                {"id": i["id"], "title": i["title"], "source": i["source"],
                 "lists": [m["name"] for m in i["matches"]], "kev": i["kev"] if c["alert_on_kev"] else []}
                for i in items if i["matches"] or (i["kev"] and c["alert_on_kev"])
            ][:20]
        out["now"] = fetcher.now_iso()
        return out

    # --- admin: settings, stats, export/import, maintenance ----------------------

    @app.get("/api/settings")
    def read_settings():
        return {"settings": cfg(), "defaults": SETTING_DEFAULTS, "lookup_types": LOOKUP_TYPES}

    @app.patch("/api/settings")
    def patch_settings(body: dict = Body(...)):
        before = cfg()
        try:
            after = update_settings(db, body)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        if after["refresh_minutes"] != before["refresh_minutes"]:
            wake.set()  # restart the wait with the new interval
        return {"settings": after}

    @app.post("/api/settings/reset")
    def reset_settings(body: dict = Body(default={})):
        keys = body.get("keys") or [k for k in SETTING_DEFAULTS if k not in ("custom_lookups", "custom_tools", "disabled_lookups")]
        return {"settings": update_settings(db, {k: SETTING_DEFAULTS[k] for k in keys if k in SETTING_DEFAULTS})}

    @app.get("/api/admin/stats")
    def admin_stats():
        one = lambda sql: db.one(sql)["n"]  # noqa: E731
        size = 0
        if db.path != ":memory:":
            for suffix in ("", "-wal"):
                p = Path(db.path + suffix)
                size += p.stat().st_size if p.exists() else 0
        return {
            "articles": one("SELECT COUNT(*) AS n FROM articles"),
            "unread": one("SELECT COUNT(*) AS n FROM articles WHERE read = 0"),
            "starred": one("SELECT COUNT(*) AS n FROM articles WHERE starred = 1"),
            "notes": one("SELECT COUNT(*) AS n FROM articles WHERE note != ''"),
            "cached_fulltext": one("SELECT COUNT(*) AS n FROM articles WHERE content IS NOT NULL"),
            "feeds": one("SELECT COUNT(*) AS n FROM feeds"),
            "feeds_enabled": one("SELECT COUNT(*) AS n FROM feeds WHERE enabled = 1"),
            "feed_errors": one("SELECT COUNT(*) AS n FROM feeds WHERE enabled = 1 AND last_status = 'error'"),
            "keyword_lists": one("SELECT COUNT(*) AS n FROM keyword_lists"),
            "kev": one("SELECT COUNT(*) AS n FROM kev"),
            "kev_fetched": db.get_meta("kev_fetched"),
            "last_refresh": db.get_meta("last_refresh"),
            "oldest": (db.one("SELECT MIN(published) AS n FROM articles") or {"n": None})["n"],
            "db_bytes": size,
            "db_path": db.path,
        }

    @app.get("/api/admin/export")
    def admin_export():
        feeds = [dict(r) | {"enabled": bool(r["enabled"])} for r in db.query("SELECT name, url, category, enabled FROM feeds ORDER BY category, name")]
        lists = [
            {"name": r["name"], "color": r["color"], "priority": r["priority"], "terms": json.loads(r["terms"]), "enabled": bool(r["enabled"])}
            for r in db.query("SELECT * FROM keyword_lists ORDER BY position, id")
        ]
        return JSONResponse(
            {"app": "cti-workbench", "version": 1, "exported": fetcher.now_iso(), "settings": cfg(), "feeds": feeds, "keyword_lists": lists},
            headers={"Content-Disposition": f'attachment; filename="cti-workbench-config-{datetime.now():%Y-%m-%d}.json"'},
        )

    @app.post("/api/admin/import")
    def admin_import(body: dict = Body(...)):
        if body.get("app") != "cti-workbench":
            raise HTTPException(400, "This is not a CTI Workbench config export")
        replace_lists = bool(body.get("replace_keyword_lists"))
        added_feeds = updated_lists = added_lists = 0
        try:
            if isinstance(body.get("settings"), dict):
                update_settings(db, {k: v for k, v in body["settings"].items() if k in SETTING_DEFAULTS})
        except ValueError as exc:
            raise HTTPException(400, f"settings: {exc}")
        with db.tx() as c:
            for f in body.get("feeds", [])[:500]:
                url = str(f.get("url", "")).strip()
                if urlparse(url).scheme not in ("http", "https"):
                    continue
                cur = c.execute(
                    "INSERT OR IGNORE INTO feeds(name, url, category, enabled) VALUES(?,?,?,?)",
                    (str(f.get("name") or url)[:120], url, str(f.get("category") or "News")[:40], int(bool(f.get("enabled", True)))),
                )
                added_feeds += cur.rowcount
            if replace_lists:
                c.execute("DELETE FROM keyword_lists")
            existing = {r["name"].lower(): r["id"] for r in c.execute("SELECT id, name FROM keyword_lists")}
            for pos, kl in enumerate(body.get("keyword_lists", [])[:100]):
                name = str(kl.get("name", "")).strip()[:80]
                if not name:
                    continue
                vals = (str(kl.get("color") or "#ffc81f")[:20], max(1, min(3, int(kl.get("priority") or 2))),
                        json.dumps(_terms(kl.get("terms"))), int(bool(kl.get("enabled", True))))
                if name.lower() in existing:
                    c.execute("UPDATE keyword_lists SET color=?, priority=?, terms=?, enabled=? WHERE id=?", (*vals, existing[name.lower()]))
                    updated_lists += 1
                else:
                    c.execute("INSERT INTO keyword_lists(color, priority, terms, enabled, name, position) VALUES(?,?,?,?,?,?)", (*vals, name, 100 + pos))
                    added_lists += 1
        return {"added_feeds": added_feeds, "added_lists": added_lists, "updated_lists": updated_lists}

    @app.post("/api/admin/action")
    async def admin_action(body: dict = Body(...)):
        action = body.get("action")
        with db.tx() as c:
            if action == "mark_all_read":
                n = c.execute("UPDATE articles SET read = 1 WHERE read = 0").rowcount
                return {"message": f"{n} articles marked as read"}
            if action == "purge_unstarred":
                n = c.execute("DELETE FROM articles WHERE starred = 0 AND note = ''").rowcount
                c.execute("UPDATE feeds SET etag = NULL, last_modified = NULL")
                return {"message": f"{n} articles deleted (starred and noted ones kept). Refresh to re-fetch current news."}
            if action == "clear_fulltext":
                n = c.execute("UPDATE articles SET content = NULL WHERE content IS NOT NULL").rowcount
                return {"message": f"Cached full text removed from {n} articles"}
            if action == "reset_feed_cache":
                c.execute("UPDATE feeds SET etag = NULL, last_modified = NULL")
                return {"message": "Feed caches cleared; the next refresh downloads every feed in full"}
        if action == "refresh_kev":
            db.set_meta("kev_fetched", "")
            async with fetcher.client() as client:
                await fetcher.refresh_kev(db, client)
            return {"message": f"KEV catalog reloaded: {db.get_meta('kev_count')} entries"}
        if action == "vacuum":
            with db._lock:
                db._conn.execute("VACUUM")
            return {"message": "Database compacted"}
        raise HTTPException(400, f"unknown action: {action}")

    return app


def run() -> None:
    parser = argparse.ArgumentParser(description="Personal CTI workbench (news reader + toolbox)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("CTIWB_PORT", 8765)))
    parser.add_argument("--db", default=str(DEFAULT_DB), help="SQLite file (default: data/workbench.db)")
    parser.add_argument("--refresh-minutes", type=int, default=os.environ.get("CTIWB_REFRESH"),
                        help="override the refresh interval set on the Admin page")
    parser.add_argument("--no-browser", action="store_true", help="don't open the browser")
    args = parser.parse_args()

    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    app = create_app(args.db, refresh_minutes=int(args.refresh_minutes) if args.refresh_minutes else None)
    url = f"http://127.0.0.1:{args.port}/"
    if not args.no_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    print(f"CTI Workbench running at {url}  (Ctrl+C to stop)")
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    run()
