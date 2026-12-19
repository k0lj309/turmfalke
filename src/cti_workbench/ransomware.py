"""Ransomware leak-site victims from the public ransomware.live API."""

from __future__ import annotations

import hashlib
import logging
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

import httpx

from .db import Database

log = logging.getLogger("cti_workbench")
API = "https://api.ransomware.live/v2"
KEEP_DAYS = 400
BACKFILL_MONTHS = 4
NO_SECTOR = {"", "not found", "unknown", "n/a"}


def _norm(v: dict) -> tuple | None:
    victim = (v.get("victim") or v.get("post_title") or "").strip()
    group = (v.get("group") or v.get("group_name") or "").strip()
    when = (v.get("discovered") or v.get("published") or v.get("attackdate") or "").strip()
    if not victim or not group or not when:
        return None
    try:
        ts = datetime.fromisoformat(when.replace(" ", "T").replace("Z", "+00:00"))
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    sector = (v.get("activity") or "").strip()
    if sector.lower() in NO_SECTOR:
        sector = ""
    url = (v.get("url") or v.get("post_url") or "").strip()
    if not url.startswith(("http://", "https://")):
        url = ""
    vid = hashlib.sha1(f"{group.lower()}|{victim.lower()}".encode()).hexdigest()[:20]
    return (
        vid, victim[:300], group[:80], (v.get("country") or "").strip().upper()[:2], sector[:80],
        ts.astimezone(timezone.utc).replace(microsecond=0).isoformat(),
        (v.get("domain") or v.get("website") or "").strip()[:200], url[:500],
        (v.get("description") or "").strip()[:600],
    )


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
    """Recent victims every run; the current and previous month twice a day
    (fills gaps while the app was off); a few months of history the first time."""
    now = datetime.now(timezone.utc)
    urls = [f"{API}/recentvictims"]
    last_month_sync = db.get_meta("ransom_month_sync")
    if not db.get_meta("ransom_backfilled"):
        months = BACKFILL_MONTHS
    elif not last_month_sync or datetime.fromisoformat(last_month_sync) < now - timedelta(hours=12):
        months = 2
    else:
        months = 0
    y, m = now.year, now.month
    for _ in range(months):
        urls.append(f"{API}/victims/{y}/{m:02d}")
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    new = 0
    ok_months = True
    for url in urls:
        try:
            resp = await client.get(url, follow_redirects=True, timeout=40)
            resp.raise_for_status()
            data = resp.json()
            new += store(db, data if isinstance(data, list) else [])
        except Exception as exc:
            log.warning("ransomware.live %s failed: %s", url, exc)
            if "/victims/" in url:
                ok_months = False
    if months and ok_months:
        db.set_meta("ransom_month_sync", now.isoformat())
        db.set_meta("ransom_backfilled", "1")
    cutoff = (now - timedelta(days=KEEP_DAYS)).isoformat()
    with db.tx() as c:
        c.execute("DELETE FROM ransom_victims WHERE discovered < ?", (cutoff,))
    db.set_meta("ransom_fetched", now.replace(microsecond=0).isoformat())
    return new


def _rows(db: Database, since: str, until: str, countries: list[str], sector: str, group: str) -> list:
    where, params = ["discovered >= ?", "discovered < ?"], [since, until]
    if countries:
        where.append(f"country IN ({','.join('?' * len(countries))})")
        params += countries
    if sector:
        where.append("sector = ?")
        params.append(sector)
    if group:
        where.append("lower(grp) = lower(?)")
        params.append(group)
    return db.query(f"SELECT * FROM ransom_victims WHERE {' AND '.join(where)} ORDER BY discovered DESC", params)


def summary(db: Database, days: int = 90, countries: list[str] | None = None, sector: str = "", group: str = "") -> dict:
    countries = [c.upper() for c in (countries or []) if c]
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    cur = _rows(db, since.isoformat(), now.isoformat(), countries, sector, group)
    prev = _rows(db, (since - timedelta(days=days)).isoformat(), since.isoformat(), countries, sector, group)

    # The comparison needs stored data for the whole previous period too.
    first = db.one("SELECT MIN(discovered) AS t FROM ransom_victims")["t"]
    covered_from = datetime.fromisoformat(first) if first else now
    comparable = covered_from <= since - timedelta(days=days) + timedelta(days=3)

    groups = Counter(r["grp"] for r in cur)
    prev_groups = Counter(r["grp"] for r in prev)
    sectors = Counter(r["sector"] or "Unknown" for r in cur)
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
    all_sectors = db.query("SELECT DISTINCT sector FROM ransom_victims WHERE sector != '' ORDER BY sector")
    return {
        "days": days,
        "total": len(cur),
        "prev_total": len(prev) if comparable else None,
        "comparable": comparable,
        "covered_from": covered_from.date().isoformat(),
        "top_groups": [{"group": g, "count": n, "prev": prev_groups.get(g, 0) if comparable else None} for g, n in groups.most_common(15)],
        "top_sectors": [{"sector": s, "count": n} for s, n in sectors.most_common(12)],
        "top_countries": [{"country": c, "count": n} for c, n in country_counts.most_common(12)],
        "chart_groups": top + (["Other"] if len(groups) > len(top) else []),
        "weekly": [{"week": w, "counts": dict(c)} for w, c in weeks.items()],
        "recent": [dict(r) for r in cur[:150]],
        "countries_all": [r["country"] for r in all_rows],
        "sectors_all": [r["sector"] for r in all_sectors],
        "fetched": db.get_meta("ransom_fetched"),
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
        "by_sector": [{"sector": s or "Unknown", "count": n} for s, n in Counter(r["sector"] for r in rows).most_common(8)],
        "recent": [dict(r) for r in rows[:25]],
    }
