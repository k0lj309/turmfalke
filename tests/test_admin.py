import pytest
from fastapi.testclient import TestClient

from cti_workbench.main import create_app

W = {"X-CTIWB": "1"}


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path / "a.db", background=False)) as c:
        yield c


def test_settings_defaults_and_patch(client):
    s = client.get("/api/settings").json()["settings"]
    assert s["refresh_minutes"] == 20 and s["mark_read_on_open"] is True
    r = client.patch("/api/settings", json={"refresh_minutes": 2, "retention_days": 90, "theme": "light"}, headers=W)
    assert r.status_code == 200
    s = r.json()["settings"]
    assert s["refresh_minutes"] == 5  # clamped to the minimum
    assert s["retention_days"] == 90 and s["theme"] == "light"
    assert client.get("/api/status").json()["refresh_minutes"] == 5


def test_settings_validation(client):
    assert client.patch("/api/settings", json={"theme": "pink"}, headers=W).status_code == 400
    assert client.patch("/api/settings", json={"nope": 1}, headers=W).status_code == 400
    bad = {"custom_lookups": [{"name": "X", "url": "javascript:alert(1)", "types": ["ipv4"]}]}
    assert client.patch("/api/settings", json=bad, headers=W).status_code == 400
    no_placeholder = {"custom_lookups": [{"name": "X", "url": "https://x.example/", "types": ["ipv4"]}]}
    assert client.patch("/api/settings", json=no_placeholder, headers=W).status_code == 400
    ok = {"custom_lookups": [{"name": "SIEM", "url": "https://siem.example/?q={e}", "types": ["ipv4", "bogus"]}]}
    s = client.patch("/api/settings", json=ok, headers=W).json()["settings"]
    assert s["custom_lookups"] == [{"name": "SIEM", "url": "https://siem.example/?q={e}", "types": ["ipv4"]}]


def test_reset_keeps_custom_links(client):
    siem = [{"name": "SIEM", "url": "https://siem.example/?q={e}", "types": ["ipv4"]}]
    client.patch("/api/settings", json={"retention_days": 200, "custom_lookups": siem}, headers=W)
    s = client.post("/api/settings/reset", json={}, headers=W).json()["settings"]
    assert s["retention_days"] == 60
    assert s["custom_lookups"] == siem


def test_old_toolbox_settings_are_ignored(client):
    """Configs exported before the Toolbox was removed still import cleanly."""
    old = {"app": "cti-workbench", "version": 1, "settings": {"retention_days": 90, "custom_tools": [{"n": "Wiki", "u": "https://wiki.example"}]}}
    r = client.post("/api/admin/import", json=old, headers=W)
    assert r.status_code == 200, r.text
    s = client.get("/api/settings").json()["settings"]
    assert s["retention_days"] == 90 and "custom_tools" not in s


def test_export_import_roundtrip(client, tmp_path):
    client.patch("/api/settings", json={"digest_days": 3}, headers=W)
    exported = client.get("/api/admin/export").json()
    assert exported["app"] == "turmfalke" and exported["feeds"] and exported["keyword_lists"]
    with TestClient(create_app(tmp_path / "b.db", background=False)) as other:
        other.delete("/api/keywords/1", headers=W)
        exported["feeds"].append({"name": "New", "url": "https://new.example/feed", "category": "News"})
        r = other.post("/api/admin/import", json=exported, headers=W).json()
        assert r["added_feeds"] == 1 and r["added_lists"] == 1
        assert other.get("/api/settings").json()["settings"]["digest_days"] == 3
    assert client.post("/api/admin/import", json={"app": "other"}, headers=W).status_code == 400


def test_admin_stats_and_actions(client):
    st = client.get("/api/admin/stats").json()
    assert st["feeds"] > 30 and st["articles"] == 0
    assert "deleted" in client.post("/api/admin/action", json={"action": "purge_unstarred"}, headers=W).json()["message"]
    assert client.post("/api/admin/action", json={"action": "vacuum"}, headers=W).status_code == 200
    assert client.post("/api/admin/action", json={"action": "drop_tables"}, headers=W).status_code == 400


def test_atomic_import(client):
    def snapshot():
        config = client.get("/api/admin/export").json()
        config.pop("exported")
        return config

    before = snapshot()
    good = {"name": "First", "kind": "query", "spec": {"q": "patch"}}
    payload = {"app": "turmfalke", "settings": {"digest_days": 3},
               "feeds": [{"url": "https://new.example/feed"}],
               "keyword_lists": [{"id": 13, "name": "Special"}],
               "watches": [good, {"name": "Bad", "kind": "builder", "spec": {"groups": [[]]}}]}
    response = client.post("/api/admin/import", json=payload, headers=W)
    assert response.status_code == 400 and "Bad" in response.text
    assert snapshot() == before
    for extra in [{"id": 14, "name": "SPECIAL"}, {"id": 13, "name": "Other"}]:
        bad = payload | {"watches": [], "keyword_lists": payload["keyword_lists"] + [extra]}
        assert client.post("/api/admin/import", json=bad, headers=W).status_code == 400
        assert snapshot() == before
    missing = {"name": "Unmapped", "kind": "builder", "spec": {"rows": [{"items": [{"t": "list", "id": 99}]}]}}
    response = client.post("/api/admin/import", json=payload | {"watches": [good, missing]}, headers=W)
    assert response.status_code == 400 and "Unmapped" in response.text
    assert snapshot() == before
    payload["watches"] = [good, good]
    result = client.post("/api/admin/import", json=payload, headers=W).json()
    assert result["added_watches"] == result["skipped_watch_count"] == 1
    assert result["skipped_watches"][0]["name"] == "First"



def test_frontend_cache_revalidation(client):
    for path in ("/static/style.css?v=catalog-1", "/static/app.js", "/static/catalog.js"):
        response = client.get(path)
        assert response.headers["cache-control"] == "no-cache"
        assert client.get(path, headers={"If-None-Match": response.headers["etag"]}).status_code == 304


def test_static_images_are_revalidated(tmp_path):
    """Without this, browsers guess how long to keep the logo and show an old one after an update."""
    with TestClient(create_app(tmp_path / "t.db", background=False)) as c:
        for path in ("/static/logo.svg", "/static/icon-192.png", "/static/style.css"):
            first = c.get(path)
            assert first.headers["cache-control"] == "no-cache"
            again = c.get(path, headers={"If-None-Match": first.headers["etag"]})
            assert again.status_code == 304 and again.headers["cache-control"] == "no-cache"
