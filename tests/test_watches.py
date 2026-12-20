import json
import sqlite3
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from cti_workbench import watches
from cti_workbench.db import Database
from cti_workbench.main import create_app

W = {"X-CTIWB": "1"}


def iso(**ago) -> str:
    return (datetime.now(timezone.utc) - timedelta(**ago)).replace(microsecond=0).isoformat()


def _db(tmp_path):
    return Database(tmp_path / "w.db")


def _victim(db, vid, *, grp="akira", country="DE", sector="", discovered=None, seen=None, victim=None, domain="", description=""):
    now = iso(seconds=0)
    with db.tx() as c:
        c.execute("INSERT INTO ransom_victims(id, victim, grp, country, sector, discovered, seen, domain, url, description) "
                  "VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (vid, victim or f"Victim {vid}", grp, country, sector, discovered or now, now if seen is None else seen, domain, "", description))


def _kev(db, cve, vendor, *, seen=None, added=None, product="X", due=None, ransomware=""):
    with db.tx() as c:
        c.execute("INSERT INTO kev(cve, vendor, product, name, date_added, due_date, ransomware, seen) VALUES(?,?,?,?,?,?,?,?)",
                  (cve, vendor, product, "Bug", added or datetime.now(timezone.utc).date().isoformat(), due, ransomware,
                   iso(seconds=0) if seen is None else seen))


def test_ransom_and_kev_alert_on_new_items_once(tmp_path):
    db = _db(tmp_path)
    watches.create(db, "DACH victims", "ransom", {"countries": "DE, at"})
    watches.create(db, "My vendors", "kev", {"terms": "Fortinet\nCVE-2026-0002"})
    _victim(db, "v1", country="DE")
    _victim(db, "v2", country="FR")
    _victim(db, "v3", country="AT", seen="")                       # first download: history, never alerts
    _kev(db, "CVE-2026-0001", "Fortinet")
    _kev(db, "CVE-2026-0002", "Acme")
    _kev(db, "CVE-2026-0003", "Fortinet", seen="")
    assert watches.run(db) == 3
    assert watches.run(db) == 0                                    # no duplicates on the next refresh
    refs = sorted(r["ref"] for r in db.query("SELECT ref FROM alerts"))
    assert refs == ["kev:CVE-2026-0001", "kev:CVE-2026-0002", "rv:v1"] and watches.unread(db) == 3


def test_ransom_filters(tmp_path):
    db = _db(tmp_path)
    m = lambda spec: watches.Matcher("ransom", watches.clean_spec("ransom", spec))  # noqa: E731
    v = {"country": "DE", "grp": "akira", "sector": "", "victim": "Acme Logistics GmbH", "domain": "acme.de"}
    assert m({"groups": ["Akira"]}).victim(v) and not m({"groups": "qilin"}).victim(v)
    assert m({"q": "acme"}).victim(v) and not m({"q": "globex"}).victim(v)
    assert m({"countries": ["DE"], "q": "acme.de"}).victim(v)
    # sectors only came from the old API: saved watches with them keep matching what has one
    assert not m({"countries": ["DE"], "sectors": ["Manufacturing"]}).victim(v)
    assert m({"countries": ["DE"], "sectors": ["Manufacturing"]}).victim(v | {"sector": "manufacturing"})
    for kind, spec in (("ransom", {}), ("kev", {"terms": []}), ("query", {"q": "x"}), ("builder", {})):
        try:
            watches.clean_spec(kind, spec)
        except ValueError:
            continue
        raise AssertionError(f"{kind} {spec} should be refused")


def test_backfill_adds_last_week_on_request(tmp_path):
    db = _db(tmp_path)
    _victim(db, "week", discovered=iso(days=3), seen=iso(days=3))
    _victim(db, "month", discovered=iso(days=20), seen=iso(days=20))
    _victim(db, "other", country="FR", discovered=iso(days=2), seen=iso(days=2))
    wid = watches.create(db, "Germany", "ransom", {"countries": ["DE"]})
    _victim(db, "old", discovered=iso(days=3), seen="")
    assert watches.run(db) == 0                                    # a new watch alerts only on what comes later
    assert watches.backfill(db, wid, days=7) == 2                  # ...unless asked: real matches of the last week
    assert watches.backfill(db, wid, days=7) == 0                  # no duplicates
    assert sorted(r["ref"] for r in db.query("SELECT ref FROM alerts WHERE watch_id = ?", (wid,))) == ["rv:old", "rv:week"]


def test_api(tmp_path):
    app = create_app(tmp_path / "api.db", background=False)
    db = app.state.db
    _kev(db, "CVE-2026-1111", "Ivanti", added=iso(days=3)[:10], seen=iso(days=3))
    with TestClient(app) as c:
        assert c.post("/api/watches", json={"name": "x", "kind": "query", "spec": {"q": "Ivanti"}}, headers=W).status_code == 400
        assert c.post("/api/watches", json={"name": "x", "kind": "ransom", "spec": {}}, headers=W).status_code == 400
        pv = c.post("/api/watches/preview", json={"kind": "kev", "spec": {"terms": ["Ivanti"]}}, headers=W).json()
        assert pv["count"] == 1 and pv["items"][0]["ref"] == "kev:CVE-2026-1111" and pv["items"][0]["info"]["conditions"] == ["Ivanti"]
        w = c.post("/api/watches", json={"name": "Ivanti", "kind": "kev", "spec": {"terms": ["Ivanti"]}}, headers=W).json()
        assert w["total"] == 0                                     # history is only in the preview
        _kev(db, "CVE-2026-2222", "Ivanti")
        watches.run(db)
        st = c.get(f"/api/status?since={iso(minutes=5)}").json()
        assert st["watch_unread"] == 1 and st["watch_alerts"][0]["watch"] == "Ivanti"
        items = c.get("/api/alerts").json()["items"]
        assert items[0]["ref"] == "kev:CVE-2026-2222" and items[0]["article"] is False and items[0]["read"] is False
        assert c.post("/api/alerts/read", json={"ids": [items[0]["id"]]}, headers=W).json()["unread"] == 0
        # turning a watch off hides its alerts; editing validates
        assert c.patch(f"/api/watches/{w['id']}", json={"enabled": False}, headers=W).json()["enabled"] is False
        assert c.patch(f"/api/watches/{w['id']}", json={"spec": {"terms": []}}, headers=W).status_code == 400
        exported = c.get("/api/admin/export").json()
        assert exported["watches"] == [{"name": "Ivanti", "kind": "kev", "spec": {"terms": ["Ivanti"]}, "enabled": False}]
        assert c.delete(f"/api/watches/{w['id']}", headers=W).json()["ok"]
        r = c.post("/api/admin/import", json=exported, headers=W).json()
        assert r["added_watches"] == 1 and json.loads(db.one("SELECT spec FROM watches")["spec"])["terms"] == ["Ivanti"]
        r = c.post(f"/api/watches/{db.one('SELECT id FROM watches')['id']}/backfill", json={"days": 7}, headers=W).json()
        assert r["added"] == 2 and r["watch"]["total"] == 2
        assert c.post("/api/watches/999/backfill", json={}, headers=W).status_code == 404


def test_alert_details_explain_the_hit(tmp_path):
    db = _db(tmp_path)
    _kev(db, "CVE-2025-1111", "Fortinet", product="FortiWeb", added=iso(days=2)[:10], due="2099-01-23", ransomware="Known")
    _victim(db, "v1", discovered=iso(days=1), sector="Manufacturing", victim="Example GmbH", domain="example.de",
            description="Akira says it took 40 GB of contracts.")
    r = watches.create(db, "Akira", "ransom", {"groups": ["akira"]})
    k = watches.create(db, "Forti KEV", "kev", {"terms": ["Fortinet"]})
    for wid in (r, k):
        watches.backfill(db, wid)
    alerts = [dict(x) for x in db.query("SELECT * FROM alerts ORDER BY watch_id")]
    watches.details(db, alerts)
    by = {a["ref"]: a["info"] for a in alerts}
    v = by["rv:v1"]
    assert v["type"] == "victim" and v["country"] == "DE" and v["domain"] == "example.de" and v["group_entity"] == "akira"
    assert v["conditions"] == ["akira"] and "40 GB" in "".join(s["t"] for s in v["snippet"])
    kv = by["kev:CVE-2025-1111"]
    assert kv["type"] == "kev" and kv["ransomware"] and kv["due"] == "2099-01-23" and kv["product"] == "FortiWeb"
    assert kv["conditions"] == ["Fortinet"]


def test_old_watch_kinds_are_removed_on_start(tmp_path):
    path = tmp_path / "old.db"
    db = Database(path)
    kept = watches.create(db, "KEV", "kev", {"terms": ["Ivanti"]})
    con = sqlite3.connect(path)
    for kind, spec in (("query", {"q": "x"}), ("builder", {"rows": []}), ("entity", {"entity": "apt28"})):
        wid = con.execute("INSERT INTO watches(name, kind, spec, enabled, created, checked) VALUES(?,?,?,1,'','')",
                          (kind, kind, json.dumps(spec))).lastrowid
        con.execute("INSERT INTO alerts(watch_id, ref, title, happened, created) VALUES(?, 'a', 't', '', '')", (wid,))
    con.commit()
    con.close()
    db = Database(path)
    assert [r["id"] for r in db.query("SELECT id FROM watches")] == [kept]
    assert not db.query("SELECT * FROM alerts")


def test_story_text_skips_sidebars():
    from cti_workbench.ioc import html_to_text

    page = ("<html><body><header>Menu LockBit</header><nav>APT28</nav><div class='wrap'><article class='post'>"
            "<h1>Fortinet zero-day</h1><p>" + "Attackers exploit FortiWeb in the wild. " * 15 + "</p>"
            "<div class='share-buttons'>Share</div></article><aside>Volt Typhoon</aside>"
            "<div class='related-posts'>Akira victim</div></div><footer>Turla</footer></body></html>")
    text = html_to_text(page, True)
    assert text.startswith("Fortinet zero-day") and "FortiWeb" in text
    assert not any(w in text for w in ("LockBit", "APT28", "Share", "Volt Typhoon", "Akira", "Turla"))
    # no <article>, and a wrapper whose class looks like noise: still returns the story
    odd = "<div class='comments-enabled'><p>" + "Plain story about Ivanti. " * 20 + "</p></div>"
    assert "Ivanti" in html_to_text(odd, True)


def _summary_article(db, feed, aid, title, summary, days=1):
    with db.tx() as c:
        c.execute("INSERT INTO articles(id, feed_id, title, link, summary, published, fetched) VALUES(?,?,?,?,?,?,?)",
                  (aid, feed, title, f"https://news.example/{aid}", summary, iso(days=days), iso(days=days)))


def test_entity_editing(tmp_path):
    path = tmp_path / "catalog.db"
    app = create_app(path, background=False)
    with TestClient(app) as c:
        db = app.state.db
        feed = db.one("SELECT id FROM feeds WHERE enabled=1 AND category != 'Ransomware' LIMIT 1")["id"]
        _summary_article(db, feed, "demo", "New report", "Frost Finch returns")
        entity = c.post("/api/catalog", headers=W, json={"name": "Finch research", "type": "actor", "aliases": ["Frost Finch"],
                                                          "tags": ["ignored"], "collections": ["ignored"]}).json()
        eid = entity["id"]
        assert "tags" not in entity and "collections" not in entity
        assert c.get(f"/api/entities/{eid}").json()["total"] == 1
        assert c.post("/api/catalog", headers=W, json={"name": "Frost Finch"}).status_code == 400    # alias clash
        assert c.post("/api/catalog/preview", headers=W, json={"id": eid}).json()["count"] == 1
        assert c.post("/api/catalog", headers=W, json={"id": eid, "enabled": False}).is_success
        assert c.get(f"/api/entities/{eid}").json()["total"] == 0
        assert c.post("/api/catalog", headers=W, json={"id": "apt28", "aliases": ["APT28 test alias"]}).is_success
        assert next(e for e in c.get("/api/catalog").json() if e["id"] == "apt28")["modified"]
        assert c.post("/api/catalog", headers=W, json={"id": "apt28", "reset": True}).json()["name"] == "APT28"
        config = c.get("/api/admin/export").json()
        assert "collections" not in config
    with TestClient(create_app(tmp_path / "other.db", background=False)) as c:
        assert c.get(f"/api/entities/{eid}").status_code == 404
        assert c.post("/api/admin/import", headers=W, json=config | {"collections": ["Old"]}).is_success
        assert c.get(f"/api/entities/{eid}").json()["entity"]["name"] == "Finch research"
    # patches saved by an older version still load; their tags and collections are dropped
    db = Database(tmp_path / "older.db")
    db.set_meta("catalog", json.dumps({"apt28": {"tags": ["Focus"], "collections": ["Focus"]}}))
    from cti_workbench import catalog
    assert not catalog.load(db).changes and not catalog.load(db).conflicts
