import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from cti_workbench import watches
from cti_workbench.db import Database
from cti_workbench.main import create_app
from cti_workbench.trends import EntityIndex

W = {"X-CTIWB": "1"}


def iso(**ago) -> str:
    return (datetime.now(timezone.utc) - timedelta(**ago)).replace(microsecond=0).isoformat()


def q(query: str, title: str, body: str = "") -> bool:
    return watches.parse(query).match(title, f"{title}\n{body}")


def test_query_language():
    assert q("Fortinet zero-day", "Fortinet zero day exploited")            # implicit AND, hyphen = space
    assert not q("Fortinet zero-day", "Fortinet patches bugs")
    assert q("Fortinet OR Ivanti", "Ivanti EPMM flaw")
    assert q('"remote code execution" -PoC', "Remote code execution in X")
    assert not q('"remote code execution" -PoC', "Remote code execution PoC out")
    assert q("(Germany OR DACH) AND ransomware NOT Akira", "Ransomware hits German city", "Germany ransomware")
    assert not q("(Germany OR DACH) AND ransomware NOT Akira", "Akira ransomware in Germany")
    assert q("lockbit*", "LockBit3.0 returns")
    assert q("title:Siemens", "Siemens advisory") and not q("title:Siemens", "ICS roundup", "Siemens, Rockwell")
    assert q("/CVE-2026-\\d+/", "Fix for CVE-2026-1234")
    assert not q("Fortinet", "FortinetX")                                   # whole words
    for bad in ("", "(Fortinet", "Fortinet)", "Fortinet OR", '"open', "NOT Fortinet", "AND Ivanti"):
        with pytest.raises(watches.QueryError):
            watches.parse(bad)


def _db(tmp_path):
    db = Database(tmp_path / "w.db")
    feed = db.one("SELECT id FROM feeds WHERE enabled = 1 LIMIT 1")["id"]
    return db, feed


def _article(db, feed, aid, title, *, fetched, published=None):
    with db.tx() as c:
        c.execute("INSERT INTO articles(id, feed_id, title, link, summary, published, fetched) VALUES(?,?,?,?,?,?,?)",
                  (aid, feed, title, f"https://news.example/{aid}", "", published or fetched, fetched))


def test_run_alerts_only_new_items_once(tmp_path):
    db, feed = _db(tmp_path)
    _article(db, feed, "old", "Fortinet zero-day before the watch", fetched=iso(hours=2))
    wid = watches.create(db, "Fortinet", "query", {"q": "Fortinet"})
    idx = EntityIndex()
    _article(db, feed, "new", "Fortinet zero-day exploited", fetched=iso(seconds=0))
    _article(db, feed, "history", "Fortinet bug from last year", fetched=iso(seconds=0), published=iso(days=40))
    assert watches.run(db, idx.of) == 1
    assert watches.run(db, idx.of) == 0                       # no duplicates on the next refresh
    rows = db.query("SELECT ref FROM alerts WHERE watch_id = ?", (wid,))
    assert [r["ref"] for r in rows] == ["new"] and watches.unread(db) == 1


def test_entity_ransom_and_kev_watches(tmp_path):
    db, feed = _db(tmp_path)
    idx = EntityIndex()
    watches.create(db, "APT28", "entity", {"entity": "apt28"})
    watches.create(db, "DACH victims", "ransom", {"countries": "DE, AT", "sectors": ["Manufacturing"]})
    watches.create(db, "My vendors", "kev", {"terms": "Fortinet\nCVE-2026-0002"})
    _article(db, feed, "a1", "Forest Blizzard targets logistics", fetched=iso(seconds=0))
    now, day = iso(seconds=0), datetime.now(timezone.utc).date().isoformat()
    with db.tx() as c:
        for vid, country, sector, seen in (("v1", "DE", "Manufacturing", now), ("v2", "FR", "Manufacturing", now),
                                           ("v3", "AT", "Manufacturing", "")):  # v3: first download, history
            c.execute("INSERT INTO ransom_victims(id, victim, grp, country, sector, discovered, seen) VALUES(?,?,?,?,?,?,?)",
                      (vid, f"Victim {vid}", "akira", country, sector, now, seen))
        for cve, vendor, seen in (("CVE-2026-0001", "Fortinet", now), ("CVE-2026-0002", "Acme", now), ("CVE-2026-0003", "Fortinet", "")):
            c.execute("INSERT INTO kev(cve, vendor, product, name, date_added, seen) VALUES(?,?,?,?,?,?)", (cve, vendor, "X", "Bug", day, seen))
    assert watches.run(db, idx.of) == 4
    refs = sorted(r["ref"] for r in db.query("SELECT ref FROM alerts"))
    assert refs == ["a1", "kev:CVE-2026-0001", "kev:CVE-2026-0002", "rv:v1"]


def test_ransomware_entity_watch_includes_leak_site_victims(tmp_path):
    db, _ = _db(tmp_path)
    watches.create(db, "Akira", "entity", {"entity": "akira"})
    with db.tx() as c:
        c.execute("INSERT INTO ransom_victims(id, victim, grp, discovered, seen) VALUES('v','Acme GmbH','akira',?,?)", (iso(seconds=0), iso(seconds=0)))
    assert watches.run(db, EntityIndex().of) == 1


def test_api(tmp_path):
    app = create_app(tmp_path / "api.db", background=False)
    db = app.state.db
    feed = db.one("SELECT id FROM feeds LIMIT 1")["id"]
    _article(db, feed, "p1", "Ivanti EPMM exploited", fetched=iso(days=3))
    with TestClient(app) as c:
        assert c.post("/api/watches", json={"name": "x", "kind": "query", "spec": {"q": "(Ivanti"}}, headers=W).status_code == 400
        assert c.post("/api/watches", json={"name": "x", "kind": "ransom", "spec": {}}, headers=W).status_code == 400
        pv = c.post("/api/watches/preview", json={"kind": "query", "spec": {"q": "Ivanti"}}, headers=W).json()
        assert pv["count"] == 1 and pv["items"][0]["ref"] == "p1"
        w = c.post("/api/watches", json={"name": "Ivanti", "kind": "query", "spec": {"q": "Ivanti"}}, headers=W).json()
        assert w["total"] == 0                                   # history is only in the preview
        _article(db, feed, "p2", "Ivanti again", fetched=iso(seconds=0))
        watches.run(db, EntityIndex().of)
        st = c.get(f"/api/status?since={iso(minutes=5)}").json()
        assert st["watch_unread"] == 1 and st["watch_alerts"][0]["watch"] == "Ivanti"
        items = c.get("/api/alerts").json()["items"]
        assert items[0]["ref"] == "p2" and items[0]["article"] is True and items[0]["read"] is False
        assert c.post("/api/alerts/read", json={"ids": [items[0]["id"]]}, headers=W).json()["unread"] == 0
        # turning a watch off hides its alerts; editing validates
        assert c.patch(f"/api/watches/{w['id']}", json={"enabled": False}, headers=W).json()["enabled"] is False
        assert c.patch(f"/api/watches/{w['id']}", json={"spec": {"q": "OR"}}, headers=W).status_code == 400
        exported = c.get("/api/admin/export").json()
        assert exported["watches"] == [{"name": "Ivanti", "kind": "query", "spec": {"q": "Ivanti", "categories": []}, "enabled": False}]
        assert c.delete(f"/api/watches/{w['id']}", headers=W).json()["ok"]
        r = c.post("/api/admin/import", json=exported, headers=W).json()
        assert r["added_watches"] == 1 and json.loads(db.one("SELECT spec FROM watches")["spec"])["q"] == "Ivanti"
