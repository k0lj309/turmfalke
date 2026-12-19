"""Feed dates and duplicates: odd date formats, undated items, re-posted items."""
import asyncio
from datetime import datetime, timedelta, timezone

import httpx

from cti_workbench import fetcher
from cti_workbench.db import Database
from cti_workbench.fetcher import parse_feed


def rss(items: str) -> bytes:
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>{items}</channel></rss>'.encode()


def item(title, link, guid, date=""):
    pd = f"<pubDate>{date}</pubDate>" if date else ""
    return f"<item><title>{title}</title><link>{link}</link><guid isPermaLink='false'>{guid}</guid>{pd}</item>"


def recent(days: int, fmt: str) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime(fmt)


def test_crowdstrike_style_dates_are_read():
    d = recent(10, "%b %d, %Y 00:00:00-0600")  # "Dec 09, 2026 00:00:00-0600"
    rows = parse_feed(rss(item("Post", "https://cs.example/p", "https://cs.example/?p=1", d)), 1)
    published = datetime.fromisoformat(rows[0][5])
    assert published.date() == (datetime.now(timezone.utc) - timedelta(days=10)).date()
    assert rows[0][5] != rows[0][6]  # a real date, not the fetch time


def test_undated_items_fall_back_to_fetch_time():
    rows = parse_feed(rss(item("No date", "https://x.example/a", "g1")), 1)
    assert rows[0][5] == rows[0][6]


def _fetch(db: Database, body: bytes) -> dict:
    feed = db.one("SELECT * FROM feeds WHERE id = 1")
    transport = httpx.MockTransport(lambda req: httpx.Response(200, content=body))

    async def run():
        async with httpx.AsyncClient(transport=transport) as client:
            return await fetcher.fetch_feed(db, client, feed, keep_days=60)

    return asyncio.run(run())


def test_reposted_item_with_new_guid_is_not_duplicated_and_gets_real_date(tmp_path):
    db = Database(tmp_path / "d.db")
    # 1st fetch: the feed's date is unreadable -> stored with first-seen time
    _fetch(db, rss(item("Post", "https://cs.example/p", "https://cs.example/?p=1", "sometime soon")))
    first = db.one("SELECT published, fetched FROM articles WHERE link = 'https://cs.example/p'")
    assert first["published"] == first["fetched"]
    # 2nd fetch: same link under a new GUID, now with a readable date
    real = recent(10, "%b %d, %Y 00:00:00-0600")
    res = _fetch(db, rss(item("Post", "https://cs.example/p", "https://cs.example/?p=999", real)))
    rows = db.query("SELECT published, fetched FROM articles WHERE link = 'https://cs.example/p'")
    assert res["new"] == 0 and len(rows) == 1
    assert datetime.fromisoformat(rows[0]["published"]) < datetime.now(timezone.utc) - timedelta(days=9)


def test_existing_duplicates_are_cleaned_keeping_the_starred_copy(tmp_path):
    path = tmp_path / "old.db"
    db = Database(path)
    with db.tx() as c:
        c.execute("DROP INDEX idx_articles_feed_link")
        now = datetime.now(timezone.utc).isoformat()
        c.execute("INSERT INTO articles(id, feed_id, title, link, summary, published, fetched) VALUES('a',1,'T','https://d.example/x','',?,?)", (now, now))
        c.execute("INSERT INTO articles(id, feed_id, title, link, summary, published, fetched, starred) VALUES('b',1,'T','https://d.example/x','',?,?,1)", (now, now))
    db = Database(path)  # reopening runs the clean-up
    rows = db.query("SELECT id FROM articles WHERE link = 'https://d.example/x'")
    assert [r["id"] for r in rows] == ["b"]


def test_article_fetch_refuses_local_network():
    import pytest
    for url in ("http://127.0.0.1:8765/api/status", "http://localhost/", "http://192.168.1.1/admin",
                "http://10.0.0.5/", "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "file:///etc/passwd"):
        with pytest.raises(ValueError):
            asyncio.run(fetcher.fetch_article_text(url))


def test_feed_edit_rejects_non_http_url(tmp_path):
    from fastapi.testclient import TestClient
    from cti_workbench.main import create_app
    with TestClient(create_app(tmp_path / "f.db", background=False)) as c:
        r = c.patch("/api/feeds/1", json={"url": "file:///etc/passwd"}, headers={"X-CTIWB": "1"})
        assert r.status_code == 400
        assert c.patch("/api/keywords/1", json={"position": "x"}, headers={"X-CTIWB": "1"}).status_code == 400
