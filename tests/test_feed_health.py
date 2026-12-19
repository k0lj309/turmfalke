import asyncio
from datetime import datetime, timedelta, timezone

import httpx

from cti_workbench import fetcher, health
from cti_workbench.db import Database

NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)


def ago(**kw) -> str:
    return (NOW - timedelta(**kw)).isoformat()


def feed(**kw) -> dict:
    base = {"enabled": 1, "last_fetch": ago(minutes=5), "last_status": "ok", "last_error": None,
            "fail_since": None, "fails": 0, "last_items": 20, "last_ok": ago(days=40)}
    return base | kw


def state(f, **stats) -> str:
    return health.check(f, stats, NOW)["state"]


def test_health_states():
    assert state(feed(enabled=0)) == "off"
    assert state(feed(last_fetch=None)) == "pending"
    assert state(feed(last_status="error", fails=1, fail_since=ago(minutes=20))) == "failing"   # a blip
    assert state(feed(last_status="error", fails=4, fail_since=ago(hours=7))) == "broken"
    assert state(feed(last_status="error", fails=1, fail_since=ago(hours=9))) == "failing"     # one try only
    assert state(feed(last_items=0)) == "empty"
    # ~2 stories a day, nothing new for 6 days: quiet; for 1 day: fine
    assert state(feed(), recent=60, window=30, last_new=ago(days=8)) == "quiet"
    assert state(feed(), recent=60, window=30, last_new=ago(days=6)) == "ok"      # a long weekend
    assert state(feed(), recent=60, window=30, last_new=ago(days=1)) == "ok"
    assert state(feed(), recent=20, window=10, last_new=ago(days=8)) == "quiet"
    # a feed that posts every two weeks may be silent for a month
    assert state(feed(), recent=2, window=30, last_new=ago(days=30)) == "ok"
    assert state(feed(), recent=2, window=30, last_new=ago(days=70)) == "quiet"
    q = health.check(feed(), {"recent": 60, "window": 30, "last_new": ago(days=8)}, NOW)
    assert q["label"] == "No new story for 8 days" and "about 2 a day" in q["detail"]


RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
<item><title>One</title><link>https://ex.example/1</link><pubDate>Fri, 18 Dec 2026 10:00:00 GMT</pubDate></item>
</channel></rss>"""


def test_fetch_tracks_error_streaks(tmp_path):
    db = Database(tmp_path / "h.db")
    fid = db.one("SELECT id FROM feeds LIMIT 1")["id"]
    answers = iter([httpx.Response(500), httpx.Response(502), httpx.Response(200, content=RSS)])

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: next(answers))) as client:
            for _ in range(3):
                f = db.one("SELECT * FROM feeds WHERE id = ?", (fid,))
                await fetcher.fetch_feed(db, client, f)
                yield dict(db.one("SELECT fails, fail_since, last_ok, last_items FROM feeds WHERE id = ?", (fid,)))

    async def collect():
        return [r async for r in go()]

    first, second, third = asyncio.run(collect())
    assert first["fails"] == 1 and first["fail_since"] and first["last_ok"] is None
    assert second["fails"] == 2 and second["fail_since"] == first["fail_since"]
    assert third["fails"] == 0 and third["fail_since"] is None and third["last_ok"] and third["last_items"] == 1


def test_feed_api_reports_health(tmp_path):
    from fastapi.testclient import TestClient

    from cti_workbench.main import create_app

    app = create_app(tmp_path / "a.db", background=False)
    with TestClient(app) as c:
        db = app.state.db
        fid = db.one("SELECT id FROM feeds LIMIT 1")["id"]
        with db.tx() as cur:
            cur.execute("UPDATE feeds SET last_fetch = ?, last_status = 'error', last_error = 'HTTP 404', fails = 5, fail_since = ? WHERE id = ?",
                        (fetcher.now_iso(), (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(), fid))
        row = next(f for f in c.get("/api/feeds").json() if f["id"] == fid)
        assert row["health"]["state"] == "broken" and row["health"]["label"] == "Failing for 2 days"
        problems = c.get("/api/status").json()["feed_problems"]
        assert problems and problems[0]["label"] == "Failing for 2 days"


def test_feed_with_only_old_stories_is_not_empty():
    old = RSS.replace(b"Fri, 18 Dec 2026", b"Mon, 18 Dec 2023")
    counts: dict = {}
    assert fetcher.parse_feed(old, 1, 60, counts) == [] and counts["entries"] == 1
    assert state(feed(last_items=1)) == "ok"
