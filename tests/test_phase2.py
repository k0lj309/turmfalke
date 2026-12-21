from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from cti_workbench import backup, ransomware, remote
from cti_workbench.entities import MATCHER
from cti_workbench.main import create_app

W = {"X-CTIWB": "1"}


def iso(days_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).replace(microsecond=0).isoformat()


@pytest.fixture(autouse=True)
def no_epss(monkeypatch):
    """The trends API adds EPSS scores from FIRST.org: no network in tests."""
    from cti_workbench import fetcher

    async def fake(db, cves):
        return {c: {"score": 0.42, "percentile": 0.97} for c in cves if c == "CVE-2025-1111"}

    monkeypatch.setattr(fetcher, "epss_for", fake)


@pytest.fixture
def app(tmp_path):
    app = create_app(tmp_path / "p.db", background=False)
    rows = []
    # Fancy Bear: 4 this week, 1 last week -> spiking. Lumma: steady.
    # four different news sources (feed ids 1-4); fetched 20 days ago so last week is comparable
    for i in range(4):
        rows.append((f"a{i}", i + 1, f"Fancy Bear phishing wave {i}", f"https://n.example/a{i}", "APT28 targets embassies", iso(i + 0.5), iso(20)))
    for i in range(5):  # one chatty source: capped at 3
        rows.append((f"d{i}", 5, f"Lazarus update {i}", f"https://n.example/d{i}", "", iso(1), iso(20)))
    rows.append(("b0", 1, "Forest Blizzard spotted", "https://n.example/b0", "", iso(9), iso(20)))
    rows.append(("c0", 2, "Lumma infostealer returns", "https://n.example/c0", "CVE-2025-1111 abused", iso(1), iso(20)))
    rows.append(("c1", 2, "Kids play in the fog", "https://n.example/c1", "nothing to see", iso(1), iso(20)))
    with app.state.db.tx() as c:
        c.executemany("INSERT INTO articles(id, feed_id, title, link, summary, published, fetched) VALUES(?,?,?,?,?,?,?)", rows)
    return app


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c


def test_matcher_aliases_and_ambiguous_words():
    assert MATCHER.find("Forest Blizzard and Fancy Bear") == {"apt28"}
    assert MATCHER.find("They play in the fog") == set()
    assert MATCHER.find("Play ransomware hits city") == {"play"}
    assert MATCHER.find("LockBit3.0 builder leaked") == {"lockbit"}
    assert MATCHER.find("Cisco patches ASA", "Cisco Talos") == set()


def test_trends_and_entity_page(client):
    t = client.get("/api/trends?days=7").json()
    actors = next(g for g in t["groups"] if g["type"] == "actor")["items"]
    apt28 = actors[0]
    assert apt28["id"] == "apt28" and apt28["count"] == 4 and apt28["prev"] == 1 and apt28["spiking"]
    assert next(a for a in actors if a["id"] == "lazarus-group")["count"] == 3  # per-source cap
    assert t["comparable"]
    assert any(m["id"] == "apt28" for m in t["movers"])
    assert t["cves"][0]["id"] == "CVE-2025-1111"
    page = client.get("/api/entities/apt28").json()
    assert page["total"] == 5 and "Fancy Bear" in page["entity"]["aliases"]
    assert page["entity"]["links"][0][1].endswith("/groups/G0007/")
    assert client.get("/api/entities/nope").status_code == 404
    arts = client.get("/api/articles?days=3").json()["items"]
    assert any(e["id"] == "apt28" for a in arts for e in a["entities"])


def test_ransomware_store_and_summary(app, client):
    db = app.state.db
    items = [
        {"victim": "Acme GmbH", "group": "qilin", "country": "DE", "activity": "Manufacturing", "discovered": iso(2), "url": "https://www.ransomware.live/id/x"},
        {"victim": "Beta AG", "group": "qilin", "country": "CH", "activity": "Not Found", "discovered": iso(3)},
        {"victim": "Gamma Inc", "group": "akira", "country": "US", "discovered": iso(40)},
        {"victim": "", "group": "x", "discovered": iso(1)},  # dropped
    ]
    assert ransomware.store(db, items) == 3
    assert ransomware.store(db, items) == 0  # idempotent
    d = client.get("/api/ransomware?days=30&countries=DE,CH").json()
    assert d["total"] == 2 and d["top_groups"][0]["group"] == "qilin" and d["top_groups"][0]["entity"] == "qilin"
    # oldest row is 40 days old: the 30 days before the last 30 are not covered yet
    assert not d["comparable"] and d["prev_total"] is None and d["top_groups"][0]["prev"] is None
    d14 = client.get("/api/ransomware?days=14").json()
    assert d14["comparable"] and d14["prev_total"] == 0
    assert d["groups_active"] == 1 and "top_sectors" not in d and d["source"]["state"] == "pending"
    assert client.get("/api/ransomware?days=90").json()["total"] == 3
    v = ransomware.for_groups(db, ["qilin"])
    assert v["total"] == 2


def test_backup_rotation(app, tmp_path):
    db = app.state.db
    assert backup.due(db)
    res = backup.make_backup(db, {"app": "cti-workbench"})
    assert res["bytes"] > 0 and not backup.due(db)
    folder = backup.backup_dir(db)
    for d in range(1, 20):
        (folder / f"workbench-2020-01-{d:02d}.db").write_bytes(b"x")
    backup.prune(folder)
    assert len(list(folder.glob("workbench-*.db"))) == backup.KEEP


def test_automatic_backups_can_be_turned_off(client, monkeypatch):
    from cti_workbench import fetcher

    async def no_feeds(*a, **k):
        return {"new": 0, "feeds": 0, "errors": []}

    async def no_ransom(*a, **k):
        return 0

    monkeypatch.setattr(fetcher, "refresh_all", no_feeds)
    monkeypatch.setattr(ransomware, "refresh", no_ransom)
    assert client.get("/api/settings").json()["settings"]["auto_backup"] is True
    client.patch("/api/settings", json={"auto_backup": False}, headers=W)
    assert client.get("/api/backups").json()["auto"] is False
    client.post("/api/refresh", headers=W)
    assert client.get("/api/backups").json()["items"] == []  # off: a refresh copies nothing
    assert client.post("/api/backups", headers=W).status_code == 200  # "Back up now" still works
    client.patch("/api/settings", json={"auto_backup": True}, headers=W)
    assert len(client.get("/api/backups").json()["items"]) == 1


def test_phone_access_requires_token(app):
    with TestClient(app, client=("100.64.0.9", 5555)) as phone:
        assert phone.get("/api/status").status_code == 401
        r = phone.get("/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"
        assert phone.get("/static/style.css").status_code == 200
        bad = phone.get("/auth?token=wrong", follow_redirects=False)
        assert bad.headers["location"] == "/login?error=1"
        tok = remote.get_token(app.state.db)
        ok = phone.get(f"/auth?token={tok}", follow_redirects=False)
        assert ok.status_code == 303 and "httponly" in ok.headers["set-cookie"].lower()
        assert phone.get("/api/status").status_code == 200
        man = phone.get("/manifest.webmanifest").json()
        assert man["start_url"] == f"/auth?token={tok}"
        # the phone cannot turn phone access off or rotate the token
        assert phone.post("/api/remote/token", headers=W).status_code == 403
        remote.new_token(app.state.db)
        assert phone.get("/api/status").status_code == 401


def test_settings_ransom_countries(client):
    s = client.patch("/api/settings", json={"ransom_countries": ["de", "AT", "xx1", "DE"]}, headers=W).json()["settings"]
    assert s["ransom_countries"] == ["AT", "DE"]


def test_backup_due_when_folder_is_empty(tmp_path):
    from cti_workbench import backup
    from cti_workbench.db import Database
    db = Database(tmp_path / "moved.db")
    db.set_meta("last_backup", datetime.now(timezone.utc).isoformat())  # copied from another machine
    assert backup.due(db)
    backup.make_backup(db, {})
    assert not backup.due(db)


def test_big4_actor_aliases():
    from cti_workbench.entities import ENTITIES, MATCHER, _norm
    owner = {}
    for e in ENTITIES:  # every name belongs to exactly one entity
        for t in e.terms:
            assert owner.setdefault(_norm(t.rstrip("*")), e.id) == e.id, t
    f = MATCHER.find
    assert f("Forest Blizzard and UAC-0001 hit Ukraine") == {"apt28"}
    assert f("The attack was linked to Midnight Blizzard") == {"apt29"}
    assert f("Contagious Interview lures developers") == {"famous-chollima"}
    assert f("Linen Typhoon and Violet Typhoon exploit servers") == {"linen-typhoon", "apt31"}
    assert f("NoName057(16) DDoS attacks on German cities") == {"noname057-16"}
    assert f("Pioneer Kitten sells access") == {"fox-kitten"}
    # old Microsoft element names count only in capitals; everyday words don't map
    assert f("ZINC targets researchers") == {"lazarus-group"}
    assert f("zinc and copper prices") == set()
    assert f("The Iridium satellite network") == set()
    assert f("MERCURY used Log4j") == {"muddywater"}
    assert f("I soon noticed the tick on my arm") == set()
    assert f("Leaked i-Soon files") == {"i-soon"}
    assert f("Tempest has just published a new victim : MERCURY DRUG CORPORATION") == set()
    assert f("New victim: CURIUM PHARMA") == set()
    assert f("CISA: ZINC targets researchers") == {"lazarus-group"}
    assert f("BRONZE BUTLER (Tick) campaign") == {"tick"}


def test_trending_cves_name_the_product(app, client):
    with app.state.db.tx() as c:
        c.execute("INSERT INTO kev(cve, vendor, product, name) VALUES('CVE-2025-1111','Ivanti','Ivanti Connect Secure','Ivanti Connect Secure Code Injection')")
        c.execute("INSERT INTO articles(id, feed_id, title, link, summary, published, fetched) VALUES('e0',3,'Fortinet FortiWeb bug CVE-2025-2222 exploited','https://n.example/e0','',?,?)", (iso(1), iso(20)))
    cves = {r["id"]: r for r in client.get("/api/trends?days=7").json()["cves"]}
    kev = cves["CVE-2025-1111"]
    assert kev["label"] == "Ivanti Connect Secure" and kev["label_from"] == "kev"   # vendor not repeated
    assert kev["epss"] == {"score": 0.42, "percentile": 0.97}
    news = cves["CVE-2025-2222"]
    assert news["label_from"] == "news" and "Fortinet" in news["label"] and news["epss"] is None


def test_backup_due_reads_the_folder_not_a_copied_timestamp(tmp_path):
    """A database moved from another machine says it was backed up today; this machine's
    newest backup is older, so a backup is due and the page shows the real time."""
    import os
    from cti_workbench.db import Database
    db = Database(tmp_path / "moved.db")
    folder = backup.backup_dir(db)
    folder.mkdir()
    old = folder / "workbench-2026-01-01.db"
    old.write_bytes(b"x")
    two_days_ago = datetime.now(timezone.utc).timestamp() - 2 * 86400
    os.utime(old, (two_days_ago, two_days_ago))
    db.set_meta("last_backup", datetime.now(timezone.utc).isoformat())  # copied from the other machine
    assert backup.due(db)
    assert backup.last_backup(db) < datetime.now(timezone.utc) - timedelta(days=1)
    backup.make_backup(db, {})
    assert not backup.due(db)
