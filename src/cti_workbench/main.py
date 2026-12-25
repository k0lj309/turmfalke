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
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from . import backup, fetcher, health, ioc, ransomware, remote, sharing, trends, watches
from . import catalog_api
from .configuration import export_config, apply_import, _terms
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


# Sent with every response. no-referrer: opening an article link never tells the site
# your Turmfalke address (e.g. the Tailscale name); frame-ancestors/X-Frame-Options:
# no other site can show the app inside a frame.
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def create_app(
    db_path: Path | str = DEFAULT_DB,
    background: bool = True,
    refresh_minutes: int | None = None,
    port: int = 8765,
    server: bool = False,
    allowed_hosts: list[str] | None = None,
) -> FastAPI:
    """server=True: homelab/server mode. Every client must sign in (no device is trusted by
    its address: behind a reverse proxy everything looks like 127.0.0.1), the Mac-only
    Tailscale listener is off, and allowed_hosts (if given) limits the Host header."""
    db = Database(db_path)
    index = trends.EntityIndex(db)
    if refresh_minutes is not None:
        update_settings(db, {"refresh_minutes": refresh_minutes})
    cfg = lambda: get_settings(db)  # noqa: E731 - always read fresh, the admin page can change it
    wake = asyncio.Event()
    state: dict[str, Any] = {"refreshing": False, "last_result": None}
    refresh_lock = asyncio.Lock()

    async def do_refresh(feed_id: int | None = None) -> dict:
        async with refresh_lock:
            db.set_meta("last_attempt", fetcher.now_iso())
            state["refreshing"] = True
            try:
                result = await fetcher.refresh_all(db, feed_id, keep_days=cfg()["retention_days"], curl=cfg()["curl_fallback"])
                if feed_id is None:
                    try:
                        async with fetcher.client() as client:
                            result["ransomware_new"] = await ransomware.refresh(db, client)
                    except Exception:
                        log.exception("ransomware.live refresh failed")  # refresh() records its own download errors
                    if cfg()["auto_backup"] and backup.due(db):
                        try:
                            await asyncio.to_thread(backup.make_backup, db, export_config(db))
                        except Exception:
                            log.exception("backup failed")
                try:  # watches that read the full story: fetch the new pages first
                    todo = await asyncio.to_thread(watches.fulltext_candidates, db)
                    if todo:
                        result["fulltext_read"] = await fetcher.fill_fulltext(db, todo)
                except Exception:
                    log.exception("full text for watches failed")
                try:  # watches: new hits into the alert inbox
                    result["watch_alerts"] = await asyncio.to_thread(watches.run, db, index.of)
                except Exception:
                    log.exception("watches failed")
                if result["feeds"] > len(result["errors"]):
                    db.set_meta("last_success", fetcher.now_iso())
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

    async def sync_remote() -> None:
        """Start or stop the Tailscale listener to match the setting."""
        listener: remote.RemoteListener = app.state.remote
        if not cfg()["remote_access"]:
            await listener.stop()
            return
        ts = await asyncio.to_thread(remote.tailscale_info, 0)
        if not (ts["running"] and ts["ip"]):
            await listener.stop()
            listener.error = "Tailscale is not running on this computer" if ts["installed"] else "Tailscale is not installed"
            return
        if not listener.running or listener.ip != ts["ip"]:
            await listener.start(ts["ip"])

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        task = asyncio.create_task(loop()) if background else None
        if background and not server:
            await sync_remote()
        yield
        await app.state.remote.stop()
        if task:
            task.cancel()

    app = FastAPI(title="Turmfalke", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.db = db
    app.state.remote = remote.RemoteListener(app, port)

    def _is_local(request: Request) -> bool:
        return (request.client.host if request.client else "") in remote.LOCAL_HOSTS

    def _trusted(request: Request) -> bool:
        """Requests that need no sign-in: only on the Mac itself, never in server mode."""
        return not server and _is_local(request)

    def _signed_in(request: Request) -> bool:
        return _trusted(request) or remote.token_ok(db, request.cookies.get(remote.COOKIE))

    server_hosts = {h.strip().lower() for h in (allowed_hosts or []) if h.strip()}

    def _allowed_hosts() -> set[str] | None:
        if server:  # None = any host; sign-in protects the app (cookies never follow a rebinding)
            return (server_hosts | {"127.0.0.1", "localhost", "testserver"}) if server_hosts and "*" not in server_hosts else None
        hosts = {"127.0.0.1", "localhost", "testserver"}
        listener = app.state.remote
        if listener.ip:
            ts = remote.tailscale_info()
            hosts |= {h.lower() for h in (listener.ip, ts.get("dns"), (ts.get("dns") or "").split(".")[0]) if h}
        return hosts

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # 1. Host check blocks DNS rebinding: only requests addressed to this
        #    Mac (localhost, or its Tailscale name/IP while phone access is on).
        host = (request.headers.get("host") or "").lower()
        host = host[1:].split("]")[0] if host.startswith("[") else host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        hosts = _allowed_hosts()
        if hosts is not None and host not in hosts:
            return PlainTextResponse("Invalid host header", status_code=400)
        # 2. Anything not from this Mac (and everything in server mode) needs the
        #    access token (once, then a cookie).
        if not _trusted(request):
            path = request.url.path
            public = path.startswith("/static/") or path in ("/auth", "/login", "/manifest.webmanifest", "/healthz")
            if not public and not remote.token_ok(db, request.cookies.get(remote.COOKIE)):
                if path.startswith("/api/"):
                    return JSONResponse({"detail": "not signed in"}, status_code=401)
                return RedirectResponse("/login", status_code=303)
        # 3. A custom header forces a CORS preflight, so other websites open in
        #    your browser cannot change data in this app.
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("x-ctiwb") != "1":
            return JSONResponse({"detail": "missing X-CTIWB header"}, status_code=403)
        resp = await call_next(request)
        if request.url.path.startswith("/static/"):  # images too: otherwise browsers keep an old logo after an update
            resp.headers["Cache-Control"] = "no-cache"
        resp.headers.update(SECURITY_HEADERS)
        return resp

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    app.include_router(watches.router(db, index.of))

    @app.get("/", include_in_schema=False)
    def home():
        return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})

    # --- phone access: sign-in, manifest ------------------------------------------

    @app.get("/login", include_in_schema=False)
    def login_page():
        return FileResponse(STATIC / "login.html", headers={"Cache-Control": "no-cache"})

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"ok": True}

    @app.get("/auth", include_in_schema=False)
    async def auth(request: Request, token: str = ""):
        if not remote.token_ok(db, token.strip()):
            await asyncio.sleep(1)  # slows down guessing (the token is 192 random bits anyway)
            return RedirectResponse("/login?error=1", status_code=303)
        resp = RedirectResponse("/", status_code=303)
        https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        resp.set_cookie(remote.COOKIE, token.strip(), max_age=400 * 86400, httponly=True, samesite="strict", path="/", secure=https)
        return resp

    @app.get("/manifest.webmanifest", include_in_schema=False)
    def manifest(request: Request):
        start = "/"
        # A Home Screen app on iPhone has its own cookie jar: give it a start URL
        # that signs it in once. Only handed out to an already signed-in phone.
        if not _trusted(request) and remote.token_ok(db, request.cookies.get(remote.COOKIE)):
            start = f"/auth?token={remote.get_token(db)}"
        return JSONResponse({
            "name": "Turmfalke", "short_name": "Turmfalke", "start_url": start, "scope": "/",
            "display": "standalone", "background_color": "#111418", "theme_color": "#111418",
            "icons": [
                {"src": "/static/icon-192.png?v=2", "sizes": "192x192", "type": "image/png"},
                {"src": "/static/icon-512.png?v=2", "sizes": "512x512", "type": "image/png"},
            ],
        }, media_type="application/manifest+json", headers={"Cache-Control": "no-store"})

    # --- articles -------------------------------------------------------------

    def _load_articles(
        days: float,
        feed: int | None,
        category: str | None,
        q: str | None,
        unread: bool,
        starred: bool,
        since_fetched: str | None = None, event_range=None, aid=None, notes=False,
    ) -> list[dict]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        where = ["a.published >= ?", "f.enabled = 1"]
        params: list[Any] = [cutoff]
        if not days:
            where, params = ["f.enabled = 1"], []
        if aid or (not days and starred):
            where, params = ["1"], []
        if notes and not days:
            where, params = ["a.note != ''"], []
        if aid:
            where.append("a.id=?")
            params.append(aid)
        if event_range:
            where.append("a.event_seq > ? AND a.event_seq <= ?")
            params.extend(event_range)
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
            f"WHERE {' AND '.join(where)} ORDER BY a.published DESC",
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
            it["entities"] = [
                {"id": e, "name": db.catalog.by_id[e].name, "type": db.catalog.by_id[e].type}
                for e in sorted(index.of(it), key=lambda x: db.catalog.by_id[x].type)
            ]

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
        limit: int = 400, aid: str | None = None, exclude: str = "",
    ):
        days = max(0, min(days, 60))
        lists = _keyword_lists(db)
        items = _load_articles(days, feed, category, q, unread, False, aid=aid)
        excluded = set(exclude.split(","))
        items = [i for i in items if str(i["feed_id"]) not in excluded]
        _annotate(items, lists)
        # What you starred or noted stays visible whatever its age, read state or excluded source.
        with_star = [] if aid else _load_articles(0, feed, category, q, False, True)
        with_note = [] if aid else _load_articles(0, feed, category, q, False, False, notes=True)
        _annotate(with_star, lists)
        _annotate(with_note, lists)

        day_ago = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        counts: dict[str, int] = {}

        def bump(key: str, it: dict) -> None:
            counts[key] = counts.get(key, 0) + 1
            if not it["read"]:
                counts[f"u:{key}"] = counts.get(f"u:{key}", 0) + 1

        for key in ["all", "matched", "kev", "high", "starred", "today", "unmatched"] + [str(kl.id) for kl in lists]:
            counts[key] = counts[f"u:{key}"] = 0
        counts["notes"] = counts["u:notes"] = 0
        for it in with_star:
            bump("starred", it)
        for it in with_note:
            bump("notes", it)
        for it in items:
            bump("all", it)
            bump("matched" if (it["matches"] or it["kev"]) else "unmatched", it)
            if it["kev"]:
                bump("kev", it)
            if it["tier"] == 3:
                bump("high", it)
            if it["published"] >= day_ago:
                bump("today", it)
            for m in it["matches"]:
                bump(str(m["list_id"]), it)
        counts["unread"] = counts["u:all"]

        if starred:
            items = with_star
        elif list == "notes":
            items = with_note
        elif list == "matched":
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

        if group and list != "notes" and not starred:
            c = cfg()
            items = group_duplicates(items, c["group_window_hours"], c["group_threshold"])
        else:
            for it in items:
                it["dupes"] = []
        total = len(items)
        in_misp = {r["article"] for r in db.query("SELECT article FROM misp_events")}
        for it in items:
            it["in_misp"] = it["id"] in in_misp
        return {"items": items if starred or list == "notes" else items[: max(1, min(limit, 2000))], "total": total, "counts": counts}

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

    async def _extract(aid: str, full: bool = True) -> dict:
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
        return {"iocs": found, "error": error, "text": text}

    @app.get("/api/articles/{aid}/iocs")
    async def article_iocs(aid: str, full: bool = True):
        r = await _extract(aid, full)
        return {"iocs": r["iocs"], "kev": fetcher.kev_info(db, r["iocs"].get("cve", [])), "error": r["error"], "chars": len(r["text"])}

    app.include_router(sharing.router(db, _extract))

    # --- indicator lookup ---------------------------------------------------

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
        hl = health.feeds(db)
        return [dict(r) | {"enabled": bool(r["enabled"]), "health": hl.get(r["id"])} for r in rows]

    @app.post("/api/feeds/{fid}/refresh")
    async def refresh_feed(fid: int):
        if not db.one("SELECT id FROM feeds WHERE id = ?", (fid,)):
            raise HTTPException(404, "no such feed")
        await do_refresh(fid)
        return {"health": health.feeds(db).get(fid)}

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
        if "url" in body and urlparse(str(body["url"]).strip()).scheme not in ("http", "https"):
            raise HTTPException(400, "Feed URL must start with http:// or https://")
        for key in ("name", "category", "url"):
            if key in body:
                sets.append(f"{key} = ?")
                params.append(str(body[key]).strip()[:2000])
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
            try:
                params.append(int(body["position"]))
            except (TypeError, ValueError):
                raise HTTPException(400, "position must be a number") from None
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
            watches.protect_lists(c, {kid})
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
    def status(since: str | None = None, cursor: int | None = None):
        out: dict[str, Any] = {
            "version": __version__,
            "last_refresh": db.get_meta("last_refresh"),
            "refreshing": state["refreshing"],
            "kev_count": int(db.get_meta("kev_count") or 0),
            "kev_fetched": db.get_meta("kev_fetched"),
            "articles": db.one("SELECT COUNT(*) AS n FROM articles")["n"],
            "refresh_minutes": cfg()["refresh_minutes"],
            "alerts": [],
            "watch_unread": watches.unread(db),
            "watch_alerts": [],
            "feed_problems": [{"name": p["name"], "label": p["label"]} for p in health.attention(db)],
            "sources": list(health.sources(db).values()),
        }
        end = int(db.get_meta("event_seq") or 0)
        out["cursor"] = end
        if since or cursor is not None:
            out["watch_alerts"] = watches.new_since(db, since) if cursor is None else [dict(r) for r in db.query(
                "SELECT a.id,a.event_seq,a.title,a.source,w.name AS watch FROM alerts a JOIN watches w ON w.id=a.watch_id "
                "WHERE a.event_seq>? AND a.event_seq<=? AND w.enabled AND NOT a.read "
                "AND NOT a.suppressed ORDER BY a.event_seq", (cursor,end))]
            c = cfg()
            lists = [kl for kl in _keyword_lists(db) if kl.priority >= c["alert_min_priority"]]
            items = _load_articles(2, None, None, None, True, False, since_fetched=since if cursor is None else None, event_range=(cursor,end) if cursor is not None else None)
            _annotate(items, lists)
            out["alerts"] = [
                {"id": i["id"], "title": i["title"], "source": i["source"],
                 "lists": [m["name"] for m in i["matches"]], "kev": i["kev"] if c["alert_on_kev"] else []}
                for i in items if i["matches"] or (i["kev"] and c["alert_on_kev"])
             ]
        out["now"] = fetcher.now_iso()
        return out

    # --- admin: settings, stats, export/import, maintenance ----------------------

    @app.get("/api/settings")
    def read_settings():
        return {"settings": cfg(), "defaults": SETTING_DEFAULTS, "lookup_types": LOOKUP_TYPES, "server": server}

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

    # --- phone access (Tailscale) -------------------------------------------------

    def _local_only(request: Request) -> None:
        # Server mode: every request is already signed in (see guard), any device may manage sign-in.
        if not server and not _is_local(request):
            raise HTTPException(403, "Only possible on the computer running Turmfalke")

    def _base_url(request: Request) -> str:
        proto = request.headers.get("x-forwarded-proto") or request.url.scheme
        host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
        return f"{proto}://{host}/"

    def _remote_state(request: Request) -> dict:
        if server:
            base = _base_url(request)
            tok = remote.get_token(db)
            signin = f"{base}auth?token={tok}"
            return {"mode": "server", "enabled": True, "running": True, "error": None, "url": base,
                    "token": tok, "signin_url": signin, "qr": remote.qr_data_uri(signin)}
        listener: remote.RemoteListener = app.state.remote
        ts = remote.tailscale_info()
        out = {
            "enabled": cfg()["remote_access"], "running": listener.running, "error": listener.error,
            "tailscale": ts, "port": port, "url": None, "dns_url": None,
        }
        if listener.running and listener.ip:
            out["url"] = f"http://{listener.ip}:{port}/"
            if ts.get("dns"):
                out["dns_url"] = f"http://{ts['dns']}:{port}/"
            if _is_local(request):
                tok = remote.get_token(db)
                signin = f"{out['url']}auth?token={tok}"
                out |= {"token": tok, "signin_url": signin, "qr": remote.qr_data_uri(signin)}
        return out

    @app.get("/api/remote")
    def remote_status(request: Request):
        return _remote_state(request)

    @app.post("/api/remote")
    async def remote_toggle(request: Request, body: dict = Body(...)):
        if server:
            raise HTTPException(400, "In server mode access is always on; Tailscale runs in its own container")
        _local_only(request)
        update_settings(db, {"remote_access": bool(body.get("enabled"))})
        await sync_remote()
        return _remote_state(request)

    @app.post("/api/remote/token")
    def remote_new_token(request: Request):
        _local_only(request)
        remote.new_token(db)
        return _remote_state(request)

    # --- trends, entities, ransomware ----------------------------------------------

    def _kev_set() -> set[str]:
        return {r["cve"] for r in db.query("SELECT cve FROM kev")}

    @app.get("/api/trends")
    async def get_trends(days: int = 7, collection: str = ""):
        data = await asyncio.to_thread(trends.trends, db, index, _kev_set(), max(1, min(days, 90)), collection=collection)
        try:  # EPSS for the CVE list (cached a day); never hold the page up for it
            scores = await asyncio.wait_for(fetcher.epss_for(db, [r["id"] for r in data["cves"]]), 5)
        except Exception:
            scores = {}
        for r in data["cves"]:
            r["epss"] = scores.get(r["id"])
        return data

    app.include_router(catalog_api.router(db, index))

    @app.get("/api/entities")
    def list_entities():
        return [{k: entry[k] for k in ("id", "name", "type", "aliases", "collections", "enabled")}
                for entry in db.catalog.records.values()]

    @app.get("/api/entities/{eid}")
    def get_entity(eid: str, days: int = 30):
        page = trends.entity_page(db, index, eid, max(7, min(days, 90)))
        if not page:
            raise HTTPException(404, "unknown entity")
        return page

    @app.post("/api/entities/{eid}/collect")
    async def collect_entity(eid: str, days: int = 30):
        """Download full text of recent reports about this entity to mine TTPs and IOCs."""
        if eid not in db.catalog.by_id:
            raise HTTPException(404, "unknown entity")
        todo = trends.collect_candidates(db, index, eid, max(7, min(days, 90)))
        sem = asyncio.Semaphore(4)
        failed = 0

        async def one(a: dict) -> None:
            nonlocal failed
            async with sem:
                try:
                    text = await fetcher.fetch_article_text(a["link"])
                    with db.tx() as c:
                        c.execute("UPDATE articles SET content = ? WHERE id = ?", (text[:500000], a["id"]))
                except Exception:
                    failed += 1

        await asyncio.gather(*(one(a) for a in todo))
        page = trends.entity_page(db, index, eid, max(7, min(days, 90)))
        page["collected"] = len(todo) - failed
        page["collect_failed"] = failed
        return page

    @app.get("/api/ransomware")
    def ransomware_summary(days: int = 90, countries: str = "", group: str = ""):
        data = ransomware.summary(db, max(7, min(days, 365)), [c for c in countries.split(",") if c], group)
        mapping = {g.lower(): e.id for e in db.catalog.active for g in e.rl_groups}
        for g in data["top_groups"]:
            g["entity"] = mapping.get(g["group"].lower())
        return data

    @app.post("/api/settings/reset")
    def reset_settings(body: dict = Body(default={})):
        keys = body.get("keys") or [k for k in SETTING_DEFAULTS if k not in ("custom_lookups", "disabled_lookups")]
        return {"settings": update_settings(db, {k: SETTING_DEFAULTS[k] for k in keys if k in SETTING_DEFAULTS})}

    @app.get("/api/admin/stats")
    def admin_stats():
        one = lambda sql: db.one(sql)["n"]  # noqa: E731
        states = [f["state"] for f in health.feeds(db).values()]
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
            "last_attempt": db.get_meta("last_attempt"), "last_success": db.get_meta("last_success"),
            "last_backup": backup.last_backup_iso(db), "integrity": db.get_meta("integrity"),
            "conflicts": db.catalog.conflicts, "healthy": states.count("ok"),
            "inactive": sum(s in ("quiet","empty","off","pending") for s in states),
            "db_bytes": size,
            "db_path": db.path,
        }

    @app.get("/api/admin/export")
    def admin_export():
        return JSONResponse(
            export_config(db),
            headers={"Content-Disposition": f'attachment; filename="turmfalke-config-{datetime.now():%Y-%m-%d}.json"'},
        )

    @app.get("/api/backups")
    def backups():
        folder = backup.backup_dir(db)
        return {"folder": str(folder) if folder else None, "last": backup.last_backup_iso(db), "keep": backup.KEEP,
                "auto": cfg()["auto_backup"], "items": backup.list_backups(db)}

    @app.post("/api/backups")
    async def backup_now():
        try:
            res = await asyncio.to_thread(backup.make_backup, db, export_config(db))
        except Exception as exc:
            raise HTTPException(500, f"Backup failed: {exc}")
        return res

    @app.post("/api/backups/verify")
    def verify_backup(body: dict):
        name = body.get("db")
        if name not in {b["db"] for b in backup.list_backups(db)}:
            raise HTTPException(404, "Backup not found")
        ok = backup.verify(backup.backup_dir(db) / name)
        db.set_meta("integrity", name + (" OK" if ok else " failed"))
        return {"ok": ok}

    @app.post("/api/admin/import/preview")
    def preview_import(body: dict):
        return apply_import(db, wake, body, True)

    @app.post("/api/admin/import")
    def admin_import(body: dict = Body(...)):
        return apply_import(db, wake, body, False)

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
    parser = argparse.ArgumentParser(description="Turmfalke: personal threat-intel monitoring (news, trends, watches)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("CTIWB_PORT", 8765)))
    parser.add_argument("--db", default=str(DEFAULT_DB), help="SQLite file (default: data/workbench.db)")
    parser.add_argument("--refresh-minutes", type=int, default=os.environ.get("CTIWB_REFRESH"),
                        help="override the refresh interval set on the Settings page")
    parser.add_argument("--no-browser", action="store_true", help="don't open the browser")
    env_on = lambda name: os.environ.get(name, "").lower() in ("1", "true", "yes", "on")  # noqa: E731
    parser.add_argument("--server", action="store_true", default=env_on("CTIWB_SERVER"),
                        help="homelab/server mode: every device signs in (env CTIWB_SERVER=1)")
    parser.add_argument("--host", default=os.environ.get("CTIWB_HOST"),
                        help="address to listen on (default 127.0.0.1; in a container 0.0.0.0)")
    parser.add_argument("--allowed-hosts", default=os.environ.get("CTIWB_ALLOWED_HOSTS", ""),
                        help="server mode: comma-separated host names to accept (default: any)")
    parser.add_argument("--print-token", action="store_true", help="print the sign-in token and exit")
    parser.add_argument("--new-token", action="store_true", help="create a new sign-in token (signs out all devices) and exit")
    args = parser.parse_args()

    if args.print_token or args.new_token:
        db = Database(args.db)
        tok = remote.new_token(db) if args.new_token else remote.get_token(db)
        print(f"Sign-in token: {tok}\nSign in at:    <your Turmfalke address>/auth?token={tok}")
        return

    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    host = args.host or "127.0.0.1"
    app = create_app(
        args.db, refresh_minutes=int(args.refresh_minutes) if args.refresh_minutes else None, port=args.port,
        server=args.server, allowed_hosts=[h for h in args.allowed_hosts.split(",") if h.strip()],
    )
    if args.server:
        first_start = app.state.db.get_meta("remote_token") is None
        tok = remote.get_token(app.state.db)
        print(f"Turmfalke (server mode) listening on {host}:{args.port}", flush=True)
        if first_start:  # print the token once only: container logs often end up in log collectors
            print(f"First sign-in: open <your Turmfalke address>/auth?token={tok}", flush=True)
        else:
            print("Sign-in token: run  docker compose exec app turmfalke --print-token --db /data/workbench.db", flush=True)
        print("More devices: Settings > Devices & sign-in shows a QR code.", flush=True)
        uvicorn.run(app, host=host, port=args.port, log_level="warning", proxy_headers=True, forwarded_allow_ips="127.0.0.1")
        return
    url = f"http://127.0.0.1:{args.port}/"
    if not args.no_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    print(f"Turmfalke running at {url}  (Ctrl+C to stop)")
    uvicorn.run(app, host=host, port=args.port, log_level="warning")


if __name__ == "__main__":
    run()
