import json

import pytest
from fastapi.testclient import TestClient

from cti_workbench.main import create_app
from cti_workbench import catalog, watches
from cti_workbench.trends import EntityIndex


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path / "test.db", background=False), headers={"X-CTIWB":"1"}) as c:
        yield c


def test_inbox(client):
    c = client
    db = c.app.state.db
    payload = {"name":"Group", "kind":"ransom","spec":{"groups":["qilin"]}}
    assert c.post("/api/watches/preview", json=payload).is_success
    wid = c.post("/api/watches",json=payload).json()["id"]
    assert c.patch(f"/api/watches/{wid}", json=payload).is_success
    assert c.get("/api/catalog").is_success
    with db.tx() as con:
        con.executemany("INSERT INTO alerts(watch_id,ref,title,happened,created) VALUES(?,?, 'test','2026','2026')",
                        [(wid,str(i)) for i in range(209)])
    status = c.get("/api/status?cursor=0").json()
    assert len(status["watch_alerts"]) == 209
    assert not c.get("/api/status",params={"cursor":status["cursor"]}).json()["watch_alerts"]
    params, ids = {}, []
    for size in (100,100,9):
        page = c.get("/api/alerts",params=params).json()
        assert len(page["items"]) == size
        ids.extend(i["id"] for i in page["items"])
        params["cursor"] = page["next_cursor"]
    assert len(set(ids)) == 209
    c.patch(f"/api/watches/{wid}",json={"enabled":False})
    c.post("/api/alerts/read",json={"all":True})
    assert c.get(f"/api/alerts?watch={wid}").json()["items"][0]["read"] is False
    c.post("/api/alerts/read",json={"watch":wid})
    assert c.get(f"/api/alerts?watch={wid}").json()["items"][0]["read"]


def test_revert_and_conflict(client):
    db = client.app.state.db
    assert not catalog.Catalog({"akira":db.catalog.records["akira"]}).changes
    db.set_meta("catalog",json.dumps({"akira":{"aliases":["APT28"]}}))
    db.catalog = catalog.load(db)
    assert "akira" in db.catalog.conflicts
    assert client.post("/api/catalog/resolve",json={"discard":["akira"]}).is_success


def test_history_and_marks(client):
    db = client.app.state.db
    with db.tx() as c:
        c.execute("""INSERT INTO articles(id,feed_id,title,link,summary,published,fetched,starred,note)
            SELECT 'x',id,'alpha beta','link','story','2001-01-01','2001-01-01',1,'note' FROM feeds LIMIT 1""")
    for query in ("list=saved","starred=true"):
        assert client.get("/api/articles?days=0&"+query).json()["items"][0]["note"] == "note"
    def row(q):
        return {"items":[{"t":"word","q":q}]}
    spec = watches.clean_spec("builder",{"groups":[[row("alpha")],[row("beta"),row("missing")]]})
    alert = {"ref":"x","watch_id":0}
    watches.details(db,[alert],EntityIndex(db).of,{0:("builder",spec)})
    assert [p["t"] for p in alert["info"]["title_marks"] if p["m"]] == ["alpha"]


def test_preview_transfer(client):
    payload = {"app":"turmfalke","watches":[{"kind":"ransom","name":"Group","spec":{"groups":["qilin"]}}]}
    result = client.post("/api/admin/import/preview",json=payload).json()
    assert result["added_watches"] == 1
    assert not client.get("/api/watches").json()["watches"]
    assert client.post("/api/admin/import",json=payload).json() == result
    assert client.get("/api/admin/export").json()["watches"][0]["spec"]["groups"] == ["qilin"]
    assert client.post("/api/admin/import/preview",json=payload).json()["skipped_watch_count"] == 1
    assert client.post("/api/admin/import/preview",json=payload | {"watches":[{}]}).status_code == 400


def test_verify_backup(client,tmp_path):
    assert client.post("/api/backups").is_success
    name = client.get("/api/backups").json()["items"][0]["db"]
    def verify():
        return client.post("/api/backups/verify",json={"db":name}).json()["ok"]
    assert verify()
    (tmp_path/"backups"/name).write_bytes(b"damaged")
    assert not verify()
    assert "failed" in client.get("/api/admin/stats").json()["integrity"]


def test_mute_and_filter(client):
    db = client.app.state.db
    wid = watches.create(db,"Example","query",{"q":"alpha"})
    path = f"/api/watches/{wid}"
    for hours in (24,168):
        assert client.patch(path,json={"mute_hours":hours}).json()["muted_until"]
    with db.tx() as c:
        c.execute("INSERT INTO alerts(watch_id,ref,title,happened,created) VALUES(?, 'x','alpha','2024','2024-03-01T10:00:00')",(wid,))
    assert client.patch(path,json={"mute_hours":0}).json()["last_match"]
    assert not client.get("/api/status?cursor=0").json()["watch_alerts"]
    assert client.get("/api/alerts?sort=watch&kind=query&start=2024-03-01&end=2024-03-01").json()["items"]
    for query in ("kind=entity","start=2024-03-02","end=2024-02-29"):
        assert not client.get("/api/alerts?"+query).json()["items"]


def test_explanations_and_trends(client):
    db = client.app.state.db
    now = watches._iso(watches._now())
    with db.tx() as c:
        c.execute("""INSERT INTO articles(id,feed_id,title,link,summary,published,fetched)
            VALUES('x',1,'alpha beta','link','APT28 report',?,?)""",(now,now))
    assert not client.get("/api/articles?exclude=1").json()["items"]
    result = client.post("/api/watches/preview",json={"kind":"query","spec":{"q":"alpha OR (beta AND missing)"}}).json()
    assert result["coverage"] == {"cached":0,"feed_only":1}
    assert result["items"][0]["info"]["conditions"] == ["alpha"]
    assert client.post("/api/catalog/preview",json={"id":"apt28"}).json()["examples"][0][2] == "APT28"
    assert client.post("/api/catalog/organize",json={"action":"add","name":"Focus","field":"collections","ids":["apt28"]}).is_success
    for days in (7,14,30,90):
        data = client.get(f"/api/trends?days={days}&collection=Focus").json()
        assert data["days"] == days and not data["comparable"]
        assert [i["id"] for g in data["groups"] for i in g["items"] if i["sources"]] == ["apt28"]


def test_changed_defaults(client):
    db = client.app.state.db
    assert client.post("/api/catalog",json={"id":"apt28","name":"Local name"}).is_success
    db.set_meta("catalog_defaults", json.dumps({"apt28":{"name":"Old default"}}))
    db.catalog = catalog.load(db)
    assert "apt28" in db.catalog.conflicts
    assert client.post("/api/catalog/resolve", json={"discard":[]}).is_success
    assert not catalog.load(db).conflicts
    assert db.catalog.records["apt28"]["name"] == "Local name"


def test_conflict_is_isolated(client):
    db = client.app.state.db
    held = {"aliases": ["APT28"]}
    db.set_meta("catalog", json.dumps({"akira": held}))
    db.catalog = catalog.load(db)
    assert "akira" in db.catalog.conflicts
    # Unrelated catalog writes keep working while the conflict waits.
    assert client.post("/api/catalog", json={"id": "lockbit", "tags": ["Focus"]}).is_success
    assert client.post("/api/catalog/organize", json={"action": "create", "name": "Focus"}).is_success
    assert client.post("/api/catalog/preview", json={"id": "lockbit"}).is_success
    # A held entity can't be reorganized by accident: that would drop the held change.
    assert client.post("/api/catalog/organize", json={"action": "add", "name": "Focus", "field": "collections",
                                                     "ids": ["akira"]}).status_code == 400
    # The held change survives writes, restarts, exports and a round trip of the export.
    assert "akira" in db.catalog.conflicts
    assert json.loads(db.get_meta("catalog"))["akira"] == held
    assert "akira" in catalog.load(db).conflicts
    exported = client.get("/api/admin/export").json()
    assert exported["catalog"]["akira"] == held and exported["catalog"]["lockbit"]["tags"] == ["Focus"]
    assert client.post("/api/admin/import", json=exported).is_success
    assert "akira" in db.catalog.conflicts
    # Discarding it resolves the conflict for good.
    assert client.post("/api/catalog/resolve", json={"discard": ["akira"]}).is_success
    assert not db.catalog.conflicts and "akira" not in json.loads(db.get_meta("catalog"))
    assert db.catalog.records["lockbit"]["tags"] == ["Focus"]


def test_trend_badges_follow_retention(client):
    from datetime import datetime, timedelta, timezone
    from cti_workbench import fetcher
    db = client.app.state.db
    db.set_meta("history_from", (datetime.now(timezone.utc) - timedelta(days=61)).isoformat())
    fetcher.prune(db, 60)
    data = client.get("/api/trends?days=30").json()
    assert data["comparable"] and data["needs_retention"] is None
    data = client.get("/api/trends?days=90").json()
    assert not data["comparable"] and data["needs_retention"] == 180
    # Raising retention can't bring back pruned stories: badges wait for two periods after the last prune.
    assert client.patch("/api/settings", json={"retention_days": 180}).is_success
    data = client.get("/api/trends?days=90").json()
    assert not data["comparable"] and data["needs_retention"] is None
    assert data["comparable_from"] > datetime.now(timezone.utc).date().isoformat()


def test_new_install_history_starts_at_first_refresh(client):
    from cti_workbench import fetcher
    db = client.app.state.db
    fetcher.prune(db, 60)
    assert not client.get("/api/trends?days=7").json()["comparable"]


def test_interrupted_seed_does_not_duplicate_lists(tmp_path, monkeypatch):
    from cti_workbench import db as dbmod
    real = dbmod._put_meta

    def stop_before_marker(c, key, value):
        if key == "seeded":
            raise RuntimeError("stopped")
        real(c, key, value)

    monkeypatch.setattr(dbmod, "_put_meta", stop_before_marker)
    with pytest.raises(RuntimeError):
        dbmod.Database(tmp_path / "w.db")
    monkeypatch.setattr(dbmod, "_put_meta", real)
    fresh = dbmod.Database(tmp_path / "w.db")
    assert fresh.one("SELECT COUNT(*) AS n FROM keyword_lists")["n"] == len(dbmod.DEFAULT_KEYWORD_LISTS)


def test_recent_alerts_count_unique_items_across_pages(client):
    from datetime import timedelta

    now = watches._now()
    ids = [client.post("/api/watches", json={
        "name": name, "kind": "query", "spec": {"q": name}
    }).json()["id"] for name in ("alpha", "beta")]
    with client.app.state.db.tx() as con:
        con.executemany(
            "INSERT INTO alerts(watch_id,ref,title,happened,created) VALUES(?,?,'test','2024',?)",
            [(ids[i], ref, watches._iso(now - timedelta(hours=age))) for i, ref, age in
             [(0, "story", 1), (1, "story", 2), (0, "old", 25), (1, "rv:1", 3), (0, "kev:1", 4)]])
    page = client.get("/api/alerts?recent=true&limit=1").json()
    assert page["briefing"] == {"news": 1, "kev": 1, "ransom": 1}
    assert len(page["items"]) == 1 and page["next_cursor"]
    scoped = client.get(f"/api/alerts?recent=true&watch={ids[0]}").json()
    assert scoped["briefing"] == {"news": 1, "kev": 1}
    assert len(scoped["items"]) == 2


def test_old_list_colours_move_to_current_palette(tmp_path):
    from cti_workbench import db as dbmod
    first = dbmod.Database(tmp_path / "p.db")
    with first.tx() as c:
        c.execute("UPDATE keyword_lists SET color = '#FFC81F' WHERE id = (SELECT MIN(id) FROM keyword_lists)")
        c.execute("DELETE FROM meta WHERE key = 'palette_v3'")
    again = dbmod.Database(tmp_path / "p.db")
    assert again.one("SELECT color FROM keyword_lists ORDER BY id LIMIT 1")["color"] == "#f2b43d"
    assert again.get_meta("palette_v3") == "1"


def test_exports_from_earlier_names_still_import(client):
    exported = client.get("/api/admin/export").json()
    assert exported["app"] == "turmfalke"
    for app in ("kestrel", "windhover", "cti-workbench"):
        assert client.post("/api/admin/import/preview", json=exported | {"app": app}).is_success
