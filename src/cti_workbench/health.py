"""Feed health: notice feeds that broke, went quiet or stopped listing stories.

States:
  ok        fetching works and stories arrive at the usual pace
  failing   the last fetches failed, but not for long (often a short outage)
  broken    fetching has failed for a while: needs attention
  empty     the feed answers but lists no stories: needs attention
  quiet     fetching works, but no new story for much longer than usual: needs attention
  pending   not fetched yet
  off       turned off

The other sources (CISA KEV, ransomware.live) are not feeds: their last success or error
is kept in meta and checked the same way, so a source that stopped answering shows up
next to the feeds instead of failing quietly.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx

from .db import Database

BROKEN_AFTER = timedelta(hours=6)  # error streaks shorter than this are usually a blip
BROKEN_FAILS = 3
QUIET_MIN = timedelta(days=7)      # never call a feed quiet before this (weekends, holidays)
QUIET_FACTOR = 4                   # ... or before 4 times its usual gap between stories
RATE_DAYS = 30
ATTENTION = {"broken", "empty", "quiet"}
SOURCES = {"kev": "CISA KEV catalog", "ransomware": "ransomware.live victims"}
# Download times kept since before source health existed: an older database has these but no status yet.
FETCHED_META = {"kev": "kev_fetched", "ransomware": "ransom_fetched"}


def _dt(s: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(s) if s else None
    except ValueError:
        return None


def _span(d: timedelta) -> str:
    h = d.total_seconds() / 3600
    if h < 1:
        return "less than an hour"
    if h < 48:
        return f"{int(h)} hour{'s' if int(h) != 1 else ''}"
    return f"{int(h // 24)} days"


def _pace(per_day: float) -> str:
    if per_day >= 1:
        return f"about {round(per_day)} a day"
    per_week = per_day * 7
    if per_week >= 1:
        return f"about {round(per_week)} a week"
    return "a few a month"


def check(f: dict, stats: dict, now: datetime | None = None) -> dict:
    """f: feed row; stats: 'recent' = stories published in the observed window, 'window' = its
    length in days (the last RATE_DAYS, or less while the app is young), 'last_new' = newest fetched."""
    now = now or datetime.now(timezone.utc)
    recent = stats.get("recent") or 0
    window = max(1.0, stats.get("window") or RATE_DAYS)
    per_day = recent / window
    out = {"state": "ok", "label": "OK", "detail": "", "per_day": round(per_day, 2), "last_new": stats.get("last_new")}
    if not f["enabled"]:
        return out | {"state": "off", "label": "Off"}
    if not f["last_fetch"]:
        return out | {"state": "pending", "label": "Not fetched yet"}
    if f["last_status"] == "error":
        since = _dt(f["fail_since"]) or _dt(f["last_fetch"]) or now
        long = now - since >= BROKEN_AFTER and (f["fails"] or 0) >= BROKEN_FAILS
        return out | {"state": "broken" if long else "failing",
                      "label": f"Failing for {_span(now - since)}" if long else "Last fetch failed",
                      "detail": f["last_error"] or ""}
    if f["last_items"] == 0:
        return out | {"state": "empty", "label": "Lists no stories",
                      "detail": "The address answers but contains no stories. The feed may have moved."}
    last_new = _dt(stats.get("last_new"))
    first_ok = _dt(f["last_ok"])
    if last_new is None:
        # the feed lists stories, but all of them are older than the retention period
        return out | {"detail": "Only older stories so far"}
    usual_gap = timedelta(days=window / recent) if recent else timedelta(days=RATE_DAYS)
    allowed = max(QUIET_MIN, usual_gap * QUIET_FACTOR)
    silent = now - last_new
    if silent > allowed and first_ok:
        usual = _pace(per_day) if recent else "rarely"
        return out | {"state": "quiet", "label": f"No new story for {_span(silent)}",
                      "detail": f"Usually {usual}. The feed answers, but may have moved or stopped updating."}
    newest = f"newest {_span(silent)} ago"
    return out | {"detail": f"{_pace(per_day)} · {newest}" if recent else f"Rarely posts · {newest}"}


def feeds(db: Database) -> dict[int, dict]:
    now = datetime.now(timezone.utc)
    stats: dict[int, dict] = {}
    cutoff = (now - timedelta(days=RATE_DAYS)).isoformat()
    # Pace from the stories' own dates: a feed lists its latest items, so even on the first day
    # "50 stories over the last 4 days" tells how often it posts.
    rows = db.query(
        "SELECT feed_id, MAX(fetched) AS last_new, SUM(published >= ?) AS recent, MIN(CASE WHEN published >= ? THEN published END) AS oldest "
        "FROM articles GROUP BY feed_id", (cutoff, cutoff))
    for r in rows:
        oldest = datetime.fromisoformat(r["oldest"]) if r["oldest"] else now - timedelta(days=RATE_DAYS)
        stats[r["feed_id"]] = {"recent": r["recent"] or 0, "window": (now - oldest).total_seconds() / 86400, "last_new": r["last_new"]}
    return {f["id"]: check(dict(f), stats.get(f["id"], {}), now) for f in db.query("SELECT * FROM feeds")}


def attention(db: Database) -> list[dict]:
    names = {f["id"]: f["name"] for f in db.query("SELECT id, name FROM feeds")}
    bad = [{"id": fid, "name": names[fid], **h} for fid, h in feeds(db).items() if h["state"] in ATTENTION]
    return bad + [{"id": None, **h} for h in sources(db).values() if h["state"] in ATTENTION]


def describe(exc: Exception) -> str:
    """A short reason for a failed download, like the feed table shows."""
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code}"
    return f"{type(exc).__name__}: {exc}"[:300]


def _source(db: Database, key: str) -> dict:
    try:
        return json.loads(db.get_meta(f"source_{key}") or "{}")
    except ValueError:
        return {}


def source_ok(db: Database, key: str) -> None:
    db.set_meta(f"source_{key}", json.dumps({"ok": datetime.now(timezone.utc).replace(microsecond=0).isoformat()}))


def source_failed(db: Database, key: str, error: str) -> None:
    prev = _source(db, key)
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    db.set_meta(f"source_{key}", json.dumps({"ok": prev.get("ok", ""), "error": error[:300],
                                             "since": prev.get("since") or now, "fails": int(prev.get("fails") or 0) + 1}))


def sources(db: Database, now: datetime | None = None) -> dict[str, dict]:
    now = now or datetime.now(timezone.utc)
    out = {}
    for key, name in SOURCES.items():
        s = _source(db, key)
        base = {"key": key, "name": name, "last_ok": s.get("ok") or None, "detail": ""}
        if s.get("error"):
            since = _dt(s.get("since")) or now
            long = now - since >= BROKEN_AFTER and int(s.get("fails") or 0) >= BROKEN_FAILS
            out[key] = base | {"state": "broken" if long else "failing",
                               "label": f"Failing for {_span(now - since)}" if long else "Last update failed", "detail": s["error"]}
        elif s.get("ok"):
            out[key] = base | {"state": "ok", "label": "OK"}
        elif fetched := db.get_meta(FETCHED_META[key]):
            out[key] = base | {"state": "ok", "label": "OK", "last_ok": fetched}
        else:
            out[key] = base | {"state": "pending", "label": "Not fetched yet"}
    return out
