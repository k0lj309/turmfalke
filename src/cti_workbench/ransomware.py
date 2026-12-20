"""Ransomware leak-site victims from the public ransomware.live RSS feed.

The feed lists the latest claims (about 200, a few days' worth) with victim, group, country
and time. It is read on every refresh, so victims are only missed when the app was off for
several days. ransomware.live's free JSON API (api.ransomware.live/v2) no longer answers, and
the PRO API needs a key, so the feed is the source. It has no sector; victims stored earlier
keep theirs.
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote, urlparse

import feedparser
import httpx

from . import health
from .db import Database

log = logging.getLogger("cti_workbench")
RSS = "https://www.ransomware.live/rss.xml"
KEEP_DAYS = 400
NO_VALUE = {"", "not found", "unknown", "n/a"}
_VICTIM = re.compile(r"published a new victim\s*:\s*(.+)$", re.S)
_GROUP = re.compile(r"^\W*(.+?)\s+has just published", re.S)


def _norm(v: dict) -> tuple | None:
    victim = (v.get("victim") or "").strip()
    group = (v.get("group") or "").strip()
    when = (v.get("discovered") or "").strip()
    if not victim or not group or not when:
        return None
    try:
        ts = datetime.fromisoformat(when.replace(" ", "T").replace("Z", "+00:00"))
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    sector = (v.get("activity") or "").strip()
    if sector.lower() in NO_VALUE:
        sector = ""
    url = (v.get("url") or "").strip()
    if not url.startswith(("http://", "https://")):
        url = ""
    description = (v.get("description") or "").strip()
    if description.lower() in NO_VALUE:
        description = ""
    vid = hashlib.sha1(f"{group.lower()}|{victim.lower()}".encode()).hexdigest()[:20]
    return (
        vid, victim[:300], group[:80], (v.get("country") or "").strip().upper()[:2], sector[:80],
        ts.astimezone(timezone.utc).replace(microsecond=0).isoformat(),
        (v.get("domain") or "").strip()[:200], url[:500], description[:600],
    )


def parse_entry(e: dict) -> dict | None:
    """One feed item: "🏴‍☠️ Qilin has just published a new victim : Acme GmbH", the group's
    page as guid (…/group/qilin?…), the country code as category ("N/A" when unknown)."""
    title = (e.get("title") or "").strip()
    victim = _VICTIM.search(title)
    when = e.get("published_parsed") or e.get("updated_parsed")
    if not victim or not when:
        return None
    path = urlparse(e.get("id") or "").path
    group = unquote(path.split("/group/", 1)[1]).strip("/") if "/group/" in path else ""
    if not group:
        named = _GROUP.search(title)
        group = named.group(1).lower() if named else ""
    terms = [(t.get("term") or "").strip() for t in e.get("tags") or []]
    return {
        "victim": victim.group(1).strip(),
        "group": group,
        "country": next((t.upper() for t in terms if re.fullmatch(r"[A-Za-z]{2}", t)), ""),
        "discovered": datetime(*when[:6], tzinfo=timezone.utc).isoformat(),
        "url": e.get("link") or "",
        "description": e.get("summary") or "",
    }


def store(db: Database, items: list[dict]) -> int:
    rows = [r for r in (_norm(v) for v in items if isinstance(v, dict)) if r]
    with db.tx() as c:
        # the very first download is history, not news: it gets no "seen" time (no watch alerts)
        first = c.execute("SELECT 1 FROM ransom_victims LIMIT 1").fetchone() is None
        seen = "" if first else datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        before = c.total_changes
        c.executemany(
            "INSERT OR IGNORE INTO ransom_victims(id, victim, grp, country, sector, discovered, domain, url, description, seen) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            [(*r, seen) for r in rows],
        )
        return c.total_changes - before


async def refresh(db: Database, client: httpx.AsyncClient) -> int:
    """New victims from the feed. A failure is recorded for the health check, not raised."""
    now = datetime.now(timezone.utc)
    try:
        resp = await client.get(RSS, follow_redirects=True, timeout=40)
        resp.raise_for_status()
        items = [v for v in (parse_entry(e) for e in feedparser.parse(resp.content).entries) if v]
        if not items:
            raise ValueError("the feed lists no victims")
    except Exception as exc:
        log.warning("ransomware.live feed failed: %s", exc)
        health.source_failed(db, "ransomware", health.describe(exc))
        return 0
    new = store(db, items)
    health.source_ok(db, "ransomware")
    with db.tx() as c:
        c.execute("DELETE FROM ransom_victims WHERE discovered < ?", ((now - timedelta(days=KEEP_DAYS)).isoformat(),))
    db.set_meta("ransom_fetched", now.replace(microsecond=0).isoformat())
    return new


def _rows(db: Database, since: str, until: str, countries: list[str], group: str) -> list:
    where, params = ["discovered >= ?", "discovered < ?"], [since, until]
    if countries:
        where.append(f"country IN ({','.join('?' * len(countries))})")
        params += countries
    if group:
        where.append("lower(grp) = lower(?)")
        params.append(group)
    return db.query(f"SELECT * FROM ransom_victims WHERE {' AND '.join(where)} ORDER BY discovered DESC", params)


def summary(db: Database, days: int = 90, countries: list[str] | None = None, group: str = "") -> dict:
    countries = [c.upper() for c in (countries or []) if c]
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    cur = _rows(db, since.isoformat(), now.isoformat(), countries, group)
    prev = _rows(db, (since - timedelta(days=days)).isoformat(), since.isoformat(), countries, group)

    # The comparison needs stored data for the whole previous period too.
    first = db.one("SELECT MIN(discovered) AS t FROM ransom_victims")["t"]
    covered_from = datetime.fromisoformat(first) if first else now
    comparable = covered_from <= since - timedelta(days=days) + timedelta(days=3)

    groups = Counter(r["grp"] for r in cur)
    prev_groups = Counter(r["grp"] for r in prev)
    country_counts = Counter(r["country"] or "??" for r in cur)

    # weekly buckets (Monday-based) for the top groups
    top = [g for g, _ in groups.most_common(6)]
    start = (since - timedelta(days=since.weekday())).date()
    weeks: dict[str, dict[str, int]] = {}
    d = start
    while d <= now.date():
        weeks[d.isoformat()] = defaultdict(int)
        d += timedelta(days=7)
    for r in cur:
        day = datetime.fromisoformat(r["discovered"]).date()
        wk = (day - timedelta(days=day.weekday())).isoformat()
        if wk in weeks:
            weeks[wk][r["grp"] if r["grp"] in top else "Other"] += 1

    all_rows = db.query("SELECT DISTINCT country FROM ransom_victims WHERE country != '' ORDER BY country")
    return {
        "days": days,
        "total": len(cur),
        "prev_total": len(prev) if comparable else None,
        "comparable": comparable,
        "covered_from": covered_from.date().isoformat(),
        "groups_active": len(groups),
        "top_groups": [{"group": g, "count": n, "prev": prev_groups.get(g, 0) if comparable else None} for g, n in groups.most_common(15)],
        "top_countries": [{"country": c, "count": n} for c, n in country_counts.most_common(12)],
        "chart_groups": top + (["Other"] if len(groups) > len(top) else []),
        "weekly": [{"week": w, "counts": dict(c)} for w, c in weeks.items()],
        "recent": [dict(r) for r in cur[:150]],
        "countries_all": [r["country"] for r in all_rows],
        "fetched": db.get_meta("ransom_fetched"),
        "source": health.sources(db)["ransomware"],
        "stored": db.one("SELECT COUNT(*) AS n FROM ransom_victims")["n"],
    }


def for_groups(db: Database, names: list[str], days: int = 180) -> dict:
    """Victim stats for one entity (its ransomware.live group names)."""
    if not names:
        return {}
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    marks = ",".join("?" * len(names))
    rows = db.query(
        f"SELECT * FROM ransom_victims WHERE lower(grp) IN ({marks}) AND discovered >= ? ORDER BY discovered DESC",
        [n.lower() for n in names] + [since],
    )
    return {
        "days": days,
        "total": len(rows),
        "by_country": [{"country": c or "??", "count": n} for c, n in Counter(r["country"] for r in rows).most_common(8)],
        "recent": [dict(r) for r in rows[:25]],
    }
