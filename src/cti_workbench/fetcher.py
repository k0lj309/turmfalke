"""Fetching feeds, full article text, CISA KEV and EPSS."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import ipaddress
import re
import shutil
import socket
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import feedparser
import httpx

from . import health
from . import __version__
from .db import Database
from .ioc import html_to_text

log = logging.getLogger("cti_workbench")

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) turmfalke/" + __version__ + " (personal RSS reader)"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
MAX_BYTES = 12 * 1024 * 1024
SUMMARY_CHARS = 1500


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


# Date formats feedparser does not understand, seen in real feeds
# (e.g. CrowdStrike: "Dec 18, 2026 00:00:00-0600").
_LOOSE_FORMATS = (
    "%b %d, %Y %H:%M:%S%z", "%B %d, %Y %H:%M:%S%z", "%b %d, %Y %H:%M:%S", "%B %d, %Y %H:%M:%S",
    "%b %d, %Y", "%B %d, %Y", "%d %b %Y %H:%M:%S %z", "%d %B %Y", "%d %b %Y",
    "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d",
    "%d.%m.%Y %H:%M", "%d.%m.%Y", "%m/%d/%Y",
)


def _parse_loose(value: str) -> datetime | None:
    v = re.sub(r"\s+", " ", value or "").strip()
    v = re.sub(r"\s*(GMT|UTC|Z)$", "+0000", v)
    for fmt in _LOOSE_FORMATS:
        try:
            dt = datetime.strptime(v, fmt)
        except ValueError:
            continue
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return None


def _entry_time(entry) -> datetime | None:
    present = set(dict.keys(entry))  # plain dict keys: no feedparser "updated" fallback warnings
    for key in ("published_parsed", "updated_parsed", "created_parsed"):
        t = entry[key] if key in present else None
        if t:
            try:
                return datetime(*t[:6], tzinfo=timezone.utc)  # feedparser gives UTC
            except (TypeError, ValueError):
                continue
    for key in ("published", "updated", "created", "date"):
        dt = _parse_loose(entry[key] if key in present else "")
        if dt:
            return dt
    return None


def _clean_summary(entry) -> str:
    raw = ""
    if entry.get("summary"):
        raw = entry["summary"]
    elif entry.get("content"):
        raw = entry["content"][0].get("value", "")
    text = html_to_text(raw) if "<" in raw else raw
    text = re.sub(r"\s+", " ", text).strip()
    # Common feed boilerplate
    text = re.sub(r"The post .{0,200} appeared first on .{0,80}\.?$", "", text).strip()
    if len(text) > SUMMARY_CHARS:
        text = text[:SUMMARY_CHARS].rsplit(" ", 1)[0] + " …"
    return text


def article_id(link: str, guid: str | None) -> str:
    return hashlib.sha1((guid or link).encode("utf-8", "ignore")).hexdigest()[:20]


# Pictographs, flags and their joiners (e.g. the pirate flag ransomware.live puts in every title)
_EMOJI_RE = re.compile("[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF\u200D\uFE0F\U000E0020-\U000E007F]+")


def strip_emoji(text: str) -> str:
    return re.sub(r"[ \t]{2,}", " ", _EMOJI_RE.sub("", text)).strip()


def parse_feed(content: bytes, feed_id: int, max_age_days: int = 60, counts: dict | None = None) -> list[tuple]:
    """Parse feed bytes into rows for the articles table. counts, if given, receives
    'entries': usable stories in the feed, including ones too old to keep."""
    parsed = feedparser.parse(content)
    fetched = now_iso()
    cutoff = datetime.now(timezone.utc) - timedelta(days=max_age_days)
    rows = []
    # Entries without a readable date get the fetch time; such rows have published == fetched,
    # and the database keeps the time they were *first* seen (INSERT OR IGNORE).
    for e in parsed.entries:
        link = (e.get("link") or "").strip()
        title = re.sub(r"\s+", " ", strip_emoji(html_to_text(e.get("title") or ""))).strip()
        if not link or not title or urlparse(link).scheme not in ("http", "https"):
            continue
        if counts is not None:
            counts["entries"] = counts.get("entries", 0) + 1
        ts = _entry_time(e)
        if ts and ts > datetime.now(timezone.utc) + timedelta(days=1):
            ts = None  # some feeds put future dates
        if ts and ts < cutoff:
            continue
        rows.append(
            (
                article_id(link, e.get("id")),
                feed_id,
                title[:500],
                link,
                strip_emoji(_clean_summary(e)),
                ts.replace(microsecond=0).isoformat() if ts else fetched,
                fetched,
            )
        )
    return rows


def _host_is_public(host: str) -> bool:
    """True only if every address the name resolves to is a public internet address."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return False
    try:
        return bool(infos) and all(ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)
    except ValueError:
        return False


async def _require_public(url: str) -> None:
    """Links inside feed content may point anywhere: never let them reach the local network
    (router, NAS, homelab services, intranet) or this machine."""
    parts = urlparse(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("only http(s) links can be fetched")
    if not await asyncio.to_thread(_host_is_public, parts.hostname):
        raise ValueError(f"refusing to fetch {parts.hostname}: not a public internet address")


async def _check_request(request: httpx.Request) -> None:  # runs for every redirect hop too
    await _require_public(str(request.url))


async def _get(client: httpx.AsyncClient, url: str, headers: dict | None = None, *, curl: bool = True) -> httpx.Response:
    """curl: on 403, retry once with curl. Some CDNs (e.g. cisa.gov) block Python's TLS fingerprint
    but accept curl. That sidesteps a site's bot filter, so it is used for feeds and the KEV
    catalog only (a setting) and never for article pages."""
    resp = await client.get(url, headers=headers or {}, follow_redirects=True)
    if resp.status_code == 403 and curl and shutil.which("curl"):
        # Some CDNs (e.g. cisa.gov) block Python's TLS fingerprint but accept curl.
        body = await _curl_get(url)
        resp = httpx.Response(200, content=body, headers={"content-type": "text/html; charset=utf-8"}, request=resp.request)
    if len(resp.content) > MAX_BYTES:
        raise ValueError(f"response too large ({len(resp.content)} bytes)")
    return resp


async def _curl_get(url: str, follow: bool = True) -> bytes:
    proc = await asyncio.create_subprocess_exec(
        "curl", "-sS" + ("L" if follow else ""), "--fail", "--compressed", "--max-time", "25",
        "--max-filesize", str(MAX_BYTES), "--proto", "=http,https", "-A", UA, "--", url,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    out, err = await proc.communicate()
    if proc.returncode != 0:
        raise RuntimeError(f"HTTP 403 (curl fallback: {err.decode(errors='ignore').strip()[:150]})")
    return out


async def fetch_feed(db: Database, client: httpx.AsyncClient, feed, keep_days: int = 60, curl: bool = True) -> dict:
    headers = {}
    if feed["etag"]:
        headers["If-None-Match"] = feed["etag"]
    if feed["last_modified"]:
        headers["If-Modified-Since"] = feed["last_modified"]
    new = 0
    items = None  # stories in the response; None = not parsed (304 or error)
    status, error = "ok", None
    etag, lastmod = feed["etag"], feed["last_modified"]
    try:
        resp = await _get(client, feed["url"], headers, curl=curl)
        if resp.status_code == 304:
            status = "not modified"
        elif resp.status_code == 403:
            status, error = "error", "HTTP 403: the site blocks automated requests" + ("" if curl else " (curl retry is off in Settings → General)")
        elif resp.status_code >= 400:
            status, error = "error", f"HTTP {resp.status_code}"
        else:
            counts: dict = {}
            rows = await asyncio.to_thread(parse_feed, resp.content, feed["id"], keep_days, counts)
            items = counts.get("entries", 0)
            if not rows and b"<" not in resp.content[:200]:
                status, error = "error", "not a feed"
            with db.tx() as c:
                # A unique (feed_id, link) index also ignores re-posts under a new GUID.
                inserted = c.executemany(
                    "INSERT OR IGNORE INTO articles(id, feed_id, title, link, summary, published, fetched) "
                    "VALUES(?,?,?,?,?,?,?)",
                    rows,
                )
                new = inserted.rowcount
                # Stored with a guessed date (first seen) but the feed now has a real one: use it.
                c.executemany(
                    "UPDATE articles SET published = ? WHERE feed_id = ? AND link = ? AND published = fetched",
                    [(r[5], r[1], r[3]) for r in rows if r[5] != r[6]],
                )
            etag = resp.headers.get("etag")
            lastmod = resp.headers.get("last-modified")
    except Exception as exc:  # network errors, parse errors
        status, error = "error", f"{type(exc).__name__}: {exc}"[:300]
    now = now_iso()
    with db.tx() as c:
        c.execute(
            "UPDATE feeds SET last_fetch=?, last_status=?, last_error=?, etag=?, last_modified=? WHERE id=?",
            (now, status, error, etag, lastmod, feed["id"]),
        )
        if status == "error":
            c.execute("UPDATE feeds SET fails = fails + 1, fail_since = COALESCE(fail_since, ?) WHERE id = ?", (now, feed["id"]))
        else:
            c.execute("UPDATE feeds SET fails = 0, fail_since = NULL, last_ok = ?, last_items = COALESCE(?, last_items) WHERE id = ?",
                      (now, items, feed["id"]))
    return {"feed": feed["name"], "status": status, "new": new, "error": error}


async def refresh_all(db: Database, only_feed: int | None = None, keep_days: int = 60, curl: bool = True) -> dict:
    feeds = db.query(
        "SELECT * FROM feeds WHERE enabled = 1" + (" AND id = ?" if only_feed else ""),
        (only_feed,) if only_feed else (),
    )
    sem = asyncio.Semaphore(8)
    async with httpx.AsyncClient(timeout=25, headers={"User-Agent": UA}) as client:

        async def one(f):
            async with sem:
                return await fetch_feed(db, client, f, keep_days, curl)

        results = await asyncio.gather(*(one(f) for f in feeds))
        await refresh_kev(db, client, curl=curl)
    prune(db, keep_days)
    db.set_meta("last_refresh", now_iso())
    total_new = sum(r["new"] for r in results)
    log.info("refresh: %d feeds, %d new articles", len(results), total_new)
    return {"feeds": len(results), "new": total_new, "errors": [r for r in results if r["status"] == "error"]}


def prune(db: Database, keep_days: int = 60) -> None:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=keep_days)).isoformat()
    with db.tx() as c:
        c.execute("DELETE FROM articles WHERE published < ? AND starred = 0 AND note = ''", (cutoff,))
        # Stories are complete from when collecting began, and never before the latest cutoff.
        c.execute(
            "INSERT INTO meta(key, value) VALUES('history_from', max(?, COALESCE("
            " (SELECT MIN(fetched) FROM articles WHERE starred = 0 AND note = ''), ?)))"
            " ON CONFLICT(key) DO UPDATE SET value = max(value, ?)",
            (cutoff, now_iso(), cutoff),
        )


async def refresh_kev(db: Database, client: httpx.AsyncClient, max_age_hours: int = 12, curl: bool = True) -> None:
    last = db.get_meta("kev_fetched")
    if last and datetime.fromisoformat(last) > datetime.now(timezone.utc) - timedelta(hours=max_age_hours):
        return
    try:
        resp = await _get(client, KEV_URL, curl=curl)
        resp.raise_for_status()
        data = resp.json()
        if not data.get("vulnerabilities"):
            raise ValueError("the catalog lists no vulnerabilities")
    except Exception as exc:
        log.warning("KEV download failed: %s", exc)
        health.source_failed(db, "kev", health.describe(exc))
        return
    rows = [
        (
            v.get("cveID", "").upper(),
            v.get("vendorProject"),
            v.get("product"),
            v.get("vulnerabilityName"),
            v.get("dateAdded"),
            v.get("dueDate"),
            v.get("knownRansomwareCampaignUse"),
        )
        for v in data.get("vulnerabilities", [])
        if v.get("cveID")
    ]
    with db.tx() as c:
        # keep when each CVE was first seen; entries new since the last download get "now"
        # (the first download ever is history: no "seen" time, so no watch alerts)
        prev = dict(c.execute("SELECT cve, seen FROM kev").fetchall())
        now = now_iso() if prev else ""
        c.execute("DELETE FROM kev")
        c.executemany(
            "INSERT OR REPLACE INTO kev(cve, vendor, product, name, date_added, due_date, ransomware, seen) VALUES(?,?,?,?,?,?,?,?)",
            [(*r, prev.get(r[0], now)) for r in rows],
        )
    db.set_meta("kev_fetched", now_iso())
    db.set_meta("kev_count", str(len(rows)))
    health.source_ok(db, "kev")


async def epss_for(db: Database, cves: list[str]) -> dict[str, dict]:
    """EPSS scores, cached for a day."""
    cves = sorted({c.upper() for c in cves})[:100]
    out: dict[str, dict] = {}
    if not cves:
        return out
    day_ago = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    marks = ",".join("?" * len(cves))
    for r in db.query(f"SELECT * FROM epss WHERE cve IN ({marks}) AND fetched > ?", (*cves, day_ago)):
        out[r["cve"]] = {"score": r["score"], "percentile": r["percentile"]}
    missing = [c for c in cves if c not in out]
    if missing:
        try:
            async with httpx.AsyncClient(timeout=15, headers={"User-Agent": UA}) as client:
                resp = await client.get(EPSS_URL, params={"cve": ",".join(missing)})
                resp.raise_for_status()
                data = resp.json().get("data", [])
        except Exception as exc:
            log.warning("EPSS lookup failed: %s", exc)
            data = []
        rows = []
        for d in data:
            c = d["cve"].upper()
            out[c] = {"score": float(d["epss"]), "percentile": float(d["percentile"])}
            rows.append((c, out[c]["score"], out[c]["percentile"], now_iso()))
        if rows:
            with db.tx() as c:
                c.executemany("INSERT OR REPLACE INTO epss VALUES(?,?,?,?)", rows)
    return out


async def fetch_article_text(url: str) -> str:
    await _require_public(url)
    hooks = {"request": [_check_request]}
    async with httpx.AsyncClient(timeout=20, headers={"User-Agent": UA}, event_hooks=hooks) as client:
        # never the curl retry here: a site that blocks automated visits to its articles stays blocked
        resp = await _get(client, url, curl=False)
        if resp.status_code == 403:
            raise ValueError("the site blocks automated requests (HTTP 403)")
        resp.raise_for_status()
        ctype = resp.headers.get("content-type", "")
        if "html" not in ctype and "xml" not in ctype and "text" not in ctype:
            raise ValueError(f"not a web page ({ctype or 'unknown type'})")
        return await asyncio.to_thread(html_to_text, resp.text, True)


async def fill_fulltext(db: Database, rows: list[dict], concurrency: int = 4) -> int:
    """Fetch and store the story text of these articles (id, link). A page that can't be read
    is stored as '' so it isn't tried again. Returns how many pages were read."""
    sem = asyncio.Semaphore(concurrency)

    async def one(r):
        async with sem:
            try:
                return r["id"], (await fetch_article_text(r["link"]))[:200_000]
            except Exception as exc:
                log.info("full text of %s: %s", r["link"], exc)
                return r["id"], ""

    got = await asyncio.gather(*(one(r) for r in rows))
    with db.tx() as c:
        c.executemany("UPDATE articles SET content = ? WHERE id = ? AND content IS NULL", [(t, aid) for aid, t in got])
    return sum(1 for _, t in got if t)


def kev_info(db: Database, cves: list[str]) -> dict[str, dict]:
    if not cves:
        return {}
    cves = sorted({c.upper() for c in cves})
    marks = ",".join("?" * len(cves))
    return {
        r["cve"]: {
            "vendor": r["vendor"],
            "product": r["product"],
            "name": r["name"],
            "date_added": r["date_added"],
            "ransomware": r["ransomware"],
        }
        for r in db.query(f"SELECT * FROM kev WHERE cve IN ({marks})", cves)
    }


def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=25, headers={"User-Agent": UA})


def dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False)
