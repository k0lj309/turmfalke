from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from cti_workbench.fetcher import parse_feed
from cti_workbench.main import create_app

W = {"X-CTIWB": "1"}

RSS = f"""<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
<item><title>Fortinet zero-day CVE-2024-3400 exploited</title><link>https://news.example/a</link>
<description>&lt;p&gt;Attackers in Germany exploit &lt;b&gt;FortiGate&lt;/b&gt;.&lt;/p&gt;</description>
<pubDate>{datetime.now(timezone.utc):%a, %d %b %Y %H:%M:%S} +0000</pubDate></item>
<item><title>Weekly gardening tips</title><link>https://news.example/b</link><description>Roses</description>
<pubDate>{datetime.now(timezone.utc):%a, %d %b %Y %H:%M:%S} +0000</pubDate></item>
<item><title>bad link</title><link>javascript:alert(1)</link></item>
</channel></rss>""".encode()


@pytest.fixture
def client(tmp_path):
    app = create_app(tmp_path / "t.db", background=False)
    db = app.state.db
    rows = parse_feed(RSS, 1)
    with db.tx() as c:
        c.executemany("INSERT INTO articles(id, feed_id, title, link, summary, published, fetched) VALUES(?,?,?,?,?,?,?)", rows)
        c.execute("INSERT INTO kev(cve, vendor, product) VALUES('CVE-2024-3400','Palo Alto','PAN-OS')")
    with TestClient(app) as c:
        yield c


def test_parse_feed_strips_html_and_bad_links():
    rows = parse_feed(RSS, 1)
    assert len(rows) == 2
    assert rows[0][4] == "Attackers in Germany exploit FortiGate."


def test_articles_matching_and_kev(client):
    data = client.get("/api/articles?days=3").json()
    top = data["items"][0]
    assert top["title"].startswith("Fortinet")
    assert top["kev"] == ["CVE-2024-3400"]
    names = {m["name"] for m in top["matches"]}
    assert {"Actively exploited", "Germany / DACH"} <= names
    assert data["counts"]["kev"] == 1
    matched = client.get("/api/articles?list=matched").json()
    assert len(matched["items"]) == 1


def test_writes_need_header_and_localhost(client):
    aid = client.get("/api/articles").json()["items"][0]["id"]
    assert client.patch(f"/api/articles/{aid}", json={"starred": True}).status_code == 403
    assert client.patch(f"/api/articles/{aid}", json={"starred": True}, headers=W).status_code == 200
    assert client.get("/api/articles?starred=true").json()["items"][0]["starred"] is True
    assert client.get("/api/status", headers={"Host": "evil.example"}).status_code == 400


def test_keyword_crud_and_test(client):
    r = client.post("/api/keywords", json={"name": "Garden", "priority": 3, "terms": "roses\nRoses\n"}, headers=W).json()
    assert r["terms"] == ["roses"]
    assert client.post("/api/keywords/test", json={"terms": ["roses"]}, headers=W).json()["count"] == 1
    hit = client.get(f"/api/articles?list={r['id']}").json()["items"]
    assert [i["title"] for i in hit] == ["Weekly gardening tips"]
    assert client.delete(f"/api/keywords/{r['id']}", headers=W).status_code == 200


def test_digest_and_extract(client):
    md = client.get("/api/digest?days=1").text
    assert "Fortinet zero-day" in md and "KEV: CVE-2024-3400" in md
    out = client.post("/api/extract", json={"text": "C2 1.1.1[.]1 CVE-2024-3400"}, headers=W).json()
    assert out["iocs"]["ipv4"] == ["1.1.1.1"] and "CVE-2024-3400" in out["kev"]


def test_status_alerts(client):
    s = client.get("/api/status?since=2000-01-01T00:00:00+00:00").json()
    assert any("Fortinet" in a["title"] for a in s["alerts"])


def test_starred_and_notes_ignore_window_and_unread(tmp_path):
    from datetime import datetime, timedelta, timezone

    from fastapi.testclient import TestClient

    from cti_workbench.main import create_app

    app = create_app(tmp_path / "kept.db", background=False)
    db = app.state.db
    fid = db.one("SELECT id FROM feeds WHERE enabled LIMIT 1")["id"]
    now = datetime.now(timezone.utc)
    with db.tx() as c:
        for aid, age, read, starred, note in (("new", 0, 0, 0, ""), ("star", 90, 1, 1, ""), ("note", 90, 1, 0, "x")):
            when = (now - timedelta(days=age)).isoformat()
            c.execute("INSERT INTO articles(id,title,link,published,fetched,feed_id,read,starred,note) VALUES (?,?,?,?,?,?,?,?,?)",
                      (aid, aid, "https://example.org/" + aid, when, when, fid, read, starred, note))
    with TestClient(app) as client:
        base = f"/api/articles?days=1&unread=true&exclude={fid}"
        star, note = client.get(base + "&starred=true").json(), client.get(base + "&list=notes").json()
        assert [i["id"] for i in star["items"]] == ["star"]
        assert [i["id"] for i in note["items"]] == ["note"]
        everything = client.get("/api/articles?days=1").json()
        assert [i["id"] for i in everything["items"]] == ["new"]
        assert (everything["counts"]["all"], everything["counts"]["starred"], everything["counts"]["notes"]) == (1, 1, 1)
