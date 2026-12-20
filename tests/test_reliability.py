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
    for query in ("list=notes","starred=true"):
        assert client.get("/api/articles?days=0&"+query).json()["items"][0]["note"] == "note"
    def row(q):
        return {"items":[{"t":"word","q":q}]}
    spec = watches.clean_spec("builder",{"groups":[[row("alpha")],[row("beta"),row("missing")]]})
    alert = {"ref":"x","watch_id":0}
    watches.details(db,[alert],EntityIndex(db).of,{0:("builder",spec)})
    assert [p["t"] for p in alert["info"]["title_marks"] if p["m"]] == ["alpha"]


def test_preview_transfer(client):
    payload = {"app":"kestrel","watches":[{"kind":"ransom","name":"Group","spec":{"groups":["qilin"]}}]}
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
