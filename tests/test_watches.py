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
        assert exported["watches"] == [{"name": "Ivanti", "kind": "query", "spec": {"q": "Ivanti", "categories": [], "fulltext": False}, "enabled": False}]
        assert c.delete(f"/api/watches/{w['id']}", headers=W).json()["ok"]
        r = c.post("/api/admin/import", json=exported, headers=W).json()
        assert r["added_watches"] == 1 and json.loads(db.one("SELECT spec FROM watches")["spec"])["q"] == "Ivanti"


def test_fulltext_watches(tmp_path, monkeypatch):
    import asyncio
    from cti_workbench import fetcher

    db = Database(tmp_path / "w.db")
    news = db.one("SELECT id FROM feeds WHERE category = 'News' LIMIT 1")["id"]
    leak = db.one("SELECT id FROM feeds WHERE category = 'Ransomware' LIMIT 1")["id"]
    plain = watches.create(db, "Ivanti", "query", {"q": "Ivanti"})
    deep = watches.create(db, "Ivanti deep", "query", {"q": "Ivanti", "fulltext": True})
    actor = watches.create(db, "APT28", "entity", {"entity": "apt28", "fulltext": True})
    assert watches.fulltext_candidates(db) == []                         # nothing new yet
    _article(db, news, "a1", "Patch Tuesday roundup", fetched=iso(seconds=0))
    _article(db, leak, "a2", "Leak post", fetched=iso(seconds=0))
    _article(db, news, "a3", "Old story", fetched=iso(seconds=0), published=iso(days=30))
    assert [r["id"] for r in watches.fulltext_candidates(db)] == ["a1"]  # not the leak feed, not old news

    pages = {"https://news.example/a1": "The update also fixes Ivanti EPMM. Forest Blizzard used the flaw."}

    async def fake_text(url):
        if url not in pages:
            raise RuntimeError("HTTP 404")
        return pages[url]

    monkeypatch.setattr(fetcher, "fetch_article_text", fake_text)
    todo = watches.fulltext_candidates(db) + [{"id": "a3", "link": "https://news.example/missing"}]
    assert asyncio.run(fetcher.fill_fulltext(db, todo)) == 1
    assert db.one("SELECT content FROM articles WHERE id = 'a3'")["content"] == ""  # not retried
    assert watches.fulltext_candidates(db) == []

    watches.run(db, EntityIndex().of)
    got = {r["watch_id"]: r["detail"] for r in db.query("SELECT watch_id, detail FROM alerts")}
    assert plain not in got                                                # headline only: no match
    assert "full text" in got[deep] and "full text" in got[actor]           # alias found in the story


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


def test_backfill_adds_last_week_on_request(tmp_path):
    db, feed = _db(tmp_path)
    _article(db, feed, "week", "Fortinet zero-day exploited", fetched=iso(days=3), published=iso(days=3))
    _article(db, feed, "month", "Fortinet bug from last month", fetched=iso(days=20), published=iso(days=20))
    _article(db, feed, "other", "Ivanti patch", fetched=iso(days=2), published=iso(days=2))
    wid = watches.create(db, "Fortinet", "query", {"q": "Fortinet"})
    idx = EntityIndex()
    assert watches.run(db, idx.of) == 0                        # a new watch alerts only on what comes later
    assert watches.backfill(db, wid, idx.of, days=7) == 1      # ...unless asked: real matches of the last week
    assert watches.backfill(db, wid, idx.of, days=7) == 0      # no duplicates
    assert [r["ref"] for r in db.query("SELECT ref FROM alerts WHERE watch_id = ?", (wid,))] == ["week"]
    app = create_app(tmp_path / "bf.db", background=False)
    with TestClient(app) as c:
        w = c.post("/api/watches", json={"kind": "query", "spec": {"q": "nothing-matches-this"}}, headers=W).json()
        r = c.post(f"/api/watches/{w['id']}/backfill", json={"days": 7}, headers=W).json()
        assert r["added"] == 0 and r["watch"]["total"] == 0
        assert c.post("/api/watches/999/backfill", json={}, headers=W).status_code == 404


def test_alert_details_explain_the_hit(tmp_path):
    db, feed = _db(tmp_path)
    long_intro = "Security teams had a busy week with many patches and several advisories from vendors. " * 3
    with db.tx() as c:
        c.execute("INSERT INTO articles(id, feed_id, title, link, summary, published, fetched) VALUES(?,?,?,?,?,?,?)",
                  ("a1", feed, "Patch now", "https://news.example/a1",
                   long_intro + "APT28 exploited <b>Fortinet</b> FortiWeb via CVE-2025-1111 before the fix.", iso(days=1), iso(days=1)))
        c.execute("INSERT INTO kev(cve, vendor, product, name, date_added, due_date, ransomware) VALUES('CVE-2025-1111','Fortinet','FortiWeb','FortiWeb Path Traversal',?,'2099-01-23','Known')", (iso(days=2)[:10],))
        c.execute("INSERT INTO ransom_victims(id, victim, grp, country, sector, discovered, domain, url, description) VALUES('v1','Example GmbH','akira','DE','Manufacturing',?,'example.de','','Akira says it took 40 GB of contracts.')", (iso(days=1),))
    idx = EntityIndex()
    q = watches.create(db, "Forti", "query", {"q": "Fortinet"})
    e = watches.create(db, "Akira", "entity", {"entity": "akira"})
    k = watches.create(db, "Forti KEV", "kev", {"terms": ["Fortinet"]})
    for wid in (q, e, k):
        watches.backfill(db, wid, idx.of)
    alerts = [dict(r) for r in db.query("SELECT * FROM alerts ORDER BY watch_id")]
    watches.details(db, alerts, idx.of)
    by = {a["ref"]: a["info"] for a in alerts}

    art = by["a1"]
    assert art["type"] == "article"
    assert any(s["m"] and s["t"] == "Fortinet" for s in art["snippet"])          # the hit is marked
    assert art["snippet"][0]["t"] == "…"                                          # cut to the part that matters
    assert "<b>" not in "".join(s["t"] for s in art["snippet"])                    # no HTML
    assert {"id": "CVE-2025-1111", "kev": True} in art["cves"]
    assert any(n["id"] == "apt28" for n in art["names"])

    v = by["rv:v1"]
    assert v["type"] == "victim" and v["country"] == "DE" and v["domain"] == "example.de" and v["group_entity"] == "akira"
    assert "40 GB" in "".join(s["t"] for s in v["snippet"])

    kv = by["kev:CVE-2025-1111"]
    assert kv["type"] == "kev" and kv["ransomware"] and kv["due"] == "2099-01-23" and kv["product"] == "FortiWeb"


def _summary_article(db, feed, aid, title, summary, days=1):
    with db.tx() as c:
        c.execute("INSERT INTO articles(id, feed_id, title, link, summary, published, fetched) VALUES(?,?,?,?,?,?,?)",
                  (aid, feed, title, f"https://news.example/{aid}", summary, iso(days=days), iso(days=days)))


def test_query_builder(tmp_path):
    db, feed = _db(tmp_path)
    _summary_article(db, feed, "b1", "Akira hits a German supplier", "The group exploited CVE-2025-1111 in Cisco ASA.")
    _summary_article(db, feed, "b2", "Qilin posts new victims", "No CVE named.")
    _summary_article(db, feed, "b3", "Akira webinar recording", "Join our webinar about CVE-2025-1111 and Akira.")
    _summary_article(db, feed, "b4", "Patch Tuesday", "Microsoft fixes CVE-2025-2222.")
    with db.tx() as c:
        c.execute("INSERT INTO kev(cve, vendor, product) VALUES('CVE-2025-1111','Cisco','ASA')")
        lid = c.execute("INSERT INTO keyword_lists(name, terms) VALUES('Suppliers', '[\"german supplier\"]')").lastrowid
    idx = EntityIndex()

    def hits(rows, **extra):
        spec = watches.clean_spec("builder", {"rows": rows, **extra})
        m = watches.Matcher("builder", spec, idx.of)
        return sorted(h["ref"] for h in watches.find(db, m, days=7))

    ransomware_and_kev = [{"op": "any", "items": [{"t": "type", "type": "ransomware"}]},
                          {"op": "any", "items": [{"t": "cve", "kev": True}]}]
    assert hits(ransomware_and_kev) == ["b1", "b3"]                      # any ransomware group AND a KEV CVE
    assert hits(ransomware_and_kev + [{"op": "not", "items": [{"t": "word", "q": "webinar"}]}]) == ["b1"]
    assert hits([{"op": "any", "items": [{"t": "entity", "id": "akira"}, {"t": "entity", "id": "qilin"}]}]) == ["b1", "b2", "b3"]
    assert hits([{"op": "any", "items": [{"t": "cve", "kev": False}]}], where="title") == []   # headline only
    assert hits([{"op": "any", "items": [{"t": "list", "id": lid}]}]) == ["b1"]
    assert hits([{"op": "any", "items": [{"t": "word", "q": "patch*"}]}]) == ["b4"]

    with pytest.raises(ValueError):
        watches.clean_spec("builder", {"rows": [{"op": "not", "items": [{"t": "word", "q": "webinar"}]}]})
    with pytest.raises(ValueError):
        watches.clean_spec("builder", {"rows": [{"op": "any", "items": [{"t": "entity", "id": "nope"}]}]})

    app = create_app(tmp_path / "qb.db", background=False)
    with TestClient(app) as c:
        r = c.post("/api/watches/preview", json={"kind": "builder", "spec": {"rows": ransomware_and_kev}}, headers=W).json()
        assert r["count"] == 0 and len(r["per_day"]) == r["days"]
        w = c.post("/api/watches", json={"kind": "builder", "spec": {"rows": ransomware_and_kev, "where": "full"}}, headers=W).json()
        assert w["kind"] == "builder" and w["spec"]["where"] == "full"


@pytest.mark.parametrize("kind", ["query", "builder"])
def test_body_exclusion_overrides_summary(kind):
    rows = [{"items": [{"t": "word", "q": "patch"}]},
            {"op": "not", "items": [{"t": "word", "q": "webinar"}]}]
    spec = {"q": "patch -webinar", "fulltext": True} if kind == "query" else {"rows": rows, "where": "full"}
    matcher = watches.Matcher(kind, watches.clean_spec(kind, spec), lambda _: frozenset())
    article = dict(title="Patch", summary="", content="webinar", category="News")
    assert matcher.article_hit(article) is None
    assert matcher.article_hit(article | {"content": "details"}) == "summary"
    assert matcher.article_hit(article | {"title": "", "content": "patch"}) == "full text"


def test_builder_limits():
    item = {"t": "word", "q": "example"}
    for rows in ([{"items": [item]}] * 9, [{"items": [item] * 41}], [{"items": [item | {"q": "a" * 121}]}]):
        with pytest.raises(ValueError):
            watches.clean_spec("builder", {"rows": rows})


def test_builder_marks():
    spec = watches.clean_spec("builder", {"rows": [{"items": [
        {"t": "type", "type": "ransomware"}, {"t": "cve", "kev": True}]}]})
    extra = watches._context_marks("builder", spec, "", {"CVE-2025-1111"})
    parts = watches._snippet("Akira CVE-2025-2222 CVE-2025-1111", [], extra=extra)
    assert [p["t"] for p in parts if p["m"]] == ["Akira", "CVE-2025-1111"]


@pytest.mark.parametrize("replace", [False, True])
@pytest.mark.parametrize("grouped", [False, True])
def test_watch_list_transfer(tmp_path, replace, grouped):
    with TestClient(create_app(tmp_path / "source.db", background=False)) as src:
        lid = src.post("/api/keywords", headers=W, json={"name": "Suppliers", "terms": ["Acme"]}).json()["id"]
        watch = {"name": "Vendor", "kind": "builder", "enabled": False,
                 "spec": {"rows": [{"items": [{"t": "list", "id": lid}]}]}}
        if grouped:
            watch["spec"] = {"groups": [[{"items": [{"t": "cve"}]}], watch["spec"]["rows"]]}
        assert src.post("/api/watches", headers=W, json=watch).is_success
        config = src.get("/api/admin/export").json()
    with TestClient(create_app(tmp_path / "dest.db", background=False)) as dst:
        for name in ("Other", "Suppliers"):
            local = dst.post("/api/keywords", headers=W, json={"name": name}).json()["id"]
        assert local != lid
        config["replace_keyword_lists"] = replace
        assert dst.post("/api/admin/import", headers=W, json=config).json()["added_watches"] == 1
        saved = dst.get("/api/watches").json()["watches"][0]
        assert next(watches.list_items(saved["spec"]))["id"] == local
        assert dst.delete(f"/api/keywords/{local}", headers=W).status_code == 409
        empty = {"app": "turmfalke", "replace_keyword_lists": True, "keyword_lists": []}
        assert dst.post("/api/admin/import", headers=W, json=empty).status_code == 409
        next(watches.list_items(watch["spec"]))["id"] = 99999
        for url in ("/api/watches", "/api/watches/preview"):
            assert dst.post(url, headers=W, json=watch).status_code == 400


def test_groups_and_budget(tmp_path):
    db, feed = _db(tmp_path)
    def row(q, op="any"):
        return {"op": op, "items": [{"t": "word", "q": q}]}

    spec = {"groups": [[row("alpha"), row("beta")], [row("gamma"), row("delta")]],
            "rows": [row("webinar", "not")], "where": "full"}
    matcher = watches.Matcher("builder", watches.clean_spec("builder", spec), EntityIndex().of)
    article = dict(id="1", title="alpha", summary="delta", category="News", source="Test")
    assert not matcher.article(article)
    for word in ("beta", "gamma"):
        assert matcher.article_hit(article | {"content": word}) == "full text"
        assert not matcher.article(article | {"content": word + " webinar"})
    scoped = watches.clean_spec("builder", spec | {"where": "title", "categories": ["News"]})
    title = watches.Matcher("builder", scoped, EntityIndex().of)
    assert not title.article(article | {"summary": "beta"})
    assert title.article(article | {"title": "alpha beta"})
    assert not title.article(article | {"title": "alpha beta", "category": "Other"})
    for groups in ([[]], [[row("x")] * 8], [[row("x", "not")]]):
        with pytest.raises(ValueError):
            watches.clean_spec("builder", spec | {"groups": groups})
    wid = watches.create(db, "Grouped", "builder", spec)
    for i in range(63):
        _summary_article(db, feed, str(i), "alpha beta", "", days=0)
    with db.tx() as c:
        c.execute("UPDATE articles SET content='webinar' WHERE id='0'")
        c.execute("UPDATE articles SET content='' WHERE id='1'")
    todo = watches.fulltext_candidates(db)
    assert len(todo) == 60 and not {"0", "1"}.intersection(r["id"] for r in todo)
    assert watches.run(db, EntityIndex().of) == 62
    assert watches.backfill(db, wid, EntityIndex().of) == 0


def test_catalog_lifecycle(tmp_path):
    path = tmp_path / "catalog.db"
    app = create_app(path, background=False)
    with TestClient(app) as c:
        db = app.state.db
        feed = db.one("SELECT id FROM feeds WHERE enabled=1 AND category != 'Ransomware' LIMIT 1")["id"]
        _summary_article(db, feed, "demo", "New report", "Frost Finch returns")
        assert all(e["mentions"] == 0 for e in c.get("/api/catalog").json() if e["id"] == "apt28")
        data = {"name": "Finch research", "type": "actor", "aliases": ["Frost Finch"],
                "collections": ["Priority"], "tags": ["Test"]}
        entity = c.post("/api/catalog", headers=W, json=data).json()
        eid = entity["id"]
        assert c.get(f"/api/entities/{eid}").json()["total"] == 1
        assert c.post("/api/catalog", headers=W, json={"name": "Frost Finch"}).status_code == 400
        watch = {"kind": "builder", "name": "Priority", "spec": {"rows": [
            {"items": [{"t": "collection", "name": "Priority"}]}]}}
        assert c.post("/api/watches", headers=W, json=watch).is_success
        assert c.post("/api/catalog", headers=W, json={"id": eid, "collections": []}).status_code == 400
        for enabled in (False, True):
            assert c.post("/api/catalog", headers=W, json={"id": eid, "enabled": enabled}).is_success
            hit = c.post("/api/watches/preview", headers=W, json=watch).json()
            assert hit["count"] == int(enabled)
        assert any(p["m"] and p["t"] == "Frost Finch" for p in hit["items"][0]["info"]["snippet"])
        assert c.post("/api/catalog", headers=W, json={"id": "apt28", "name": "Custom APT28"}).is_success
        assert c.post("/api/catalog", headers=W, json={"id": "apt28", "reset": True}).json()["name"] == "APT28"
        config = c.get("/api/admin/export").json()
    with TestClient(create_app(path, background=False)) as c:
        assert c.post("/api/watches/preview", headers=W, json=watch).json()["count"] == 1
    with TestClient(create_app(tmp_path / "other.db", background=False)) as c:
        assert c.post("/api/watches", headers=W, json=watch).status_code == 400
        invalid = config | {"watches": [{"kind": "invalid", "name": "bad"}]}
        assert c.post("/api/admin/import", headers=W, json=invalid).status_code == 400
        assert c.get(f"/api/entities/{eid}").status_code == 404
        assert c.post("/api/admin/import", headers=W, json=config).json()["added_watches"] == 1
        assert c.get(f"/api/entities/{eid}").json()["entity"]["name"] == data["name"]


def test_catalog_organization(tmp_path):
    with TestClient(create_app(tmp_path / "groups.db", background=False)) as c:
        def organize(**payload):
            return c.post("/api/catalog/organize", headers=W, json=payload)

        assert organize(action="create", name="Focus").is_success
        assert c.get("/api/catalog/collections").json() == ["Focus"]
        ids = ["apt28", "akira"]
        for field in ("tags", "collections"):
            assert organize(action="add", name="Focus", field=field, ids=ids).is_success
        watch = {"kind": "builder", "name": "Grouped", "spec": {"groups": [[
            {"items": [{"t": "collection", "name": "Focus"}]}]]}}
        assert c.post("/api/watches", headers=W, json=watch).is_success
        assert organize(action="rename", old="Focus", name="Priority").is_success
        assert organize(action="delete", name="Priority").status_code == 400
        assert organize(action="remove", name="Priority", field="collections", ids=["akira"]).is_success
        entries = {e["id"]: e for e in c.get("/api/catalog").json()}
        assert entries["akira"]["tags"] == ["Focus"]
        assert entries["akira"]["watches"] == []
        assert entries["apt28"]["watches"] == ["Grouped"]
        exported = c.get("/api/admin/export").json()
        assert exported["collections"] == ["Priority"]
        assert exported["watches"][0]["spec"]["groups"][0][0]["items"][0]["name"] == "Priority"


def test_ransom_watch_takes_several_names_or_domains(tmp_path):
    db = Database(tmp_path / "names.db")
    spec = watches.clean_spec("ransom", {"q": "Acme\nexample.de, Globex Logistics,  acme"})
    assert spec["q"] == "Acme, example.de, Globex Logistics"
    m = watches.Matcher("ransom", spec, lambda a: frozenset())
    hit = lambda victim, domain="": m.victim({"country": "DE", "grp": "akira", "sector": "", "victim": victim, "domain": domain})  # noqa: E731
    assert hit("ACME GmbH") and hit("Some Firm", "shop.example.de") and hit("Globex Logistics Inc")
    assert not hit("Acmeco Ltd") and not hit("Globex") and not hit("Initech")
    with db.tx() as c:
        c.execute("INSERT INTO ransom_victims(id, victim, grp, country, discovered, domain, url, description) "
                  "VALUES('v','Shop GmbH','akira','DE',?,'shop.example.de','','')", (iso(days=1),))
    wid = watches.create(db, "Suppliers", "ransom", spec)
    watches.backfill(db, wid, lambda a: frozenset())
    alerts = [dict(r) for r in db.query("SELECT * FROM alerts")]
    watches.details(db, alerts, lambda a: frozenset())
    assert alerts[0]["info"]["conditions"] == ["example.de"]
