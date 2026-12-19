"""Homelab/server mode: every client signs in, even ones that look local (reverse proxy)."""
import pytest
from fastapi.testclient import TestClient

from cti_workbench import remote
from cti_workbench.main import create_app

W = {"X-CTIWB": "1"}


@pytest.fixture
def app(tmp_path):
    return create_app(tmp_path / "s.db", background=False, server=True)


def test_local_looking_requests_still_need_sign_in(app):
    # Behind Tailscale serve / a reverse proxy every request comes from 127.0.0.1.
    with TestClient(app, client=("127.0.0.1", 40000)) as c:
        assert c.get("/api/status").status_code == 401
        r = c.get("/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"
        assert c.get("/healthz").json() == {"ok": True}
        assert c.get("/static/style.css").status_code == 200


def test_sign_in_then_manage_devices(app):
    tok = remote.get_token(app.state.db)
    with TestClient(app, client=("127.0.0.1", 40000)) as c:
        r = c.get(f"/auth?token={tok}", follow_redirects=False, headers={"X-Forwarded-Proto": "https"})
        assert r.status_code == 303 and "secure" in r.headers["set-cookie"].lower()
        c.cookies.set(remote.COOKIE, tok)
        assert c.get("/api/status").status_code == 200
        assert c.get("/api/settings").json()["server"] is True
        st = c.get("/api/remote", headers={"Host": "cti.example.ts.net", "X-Forwarded-Proto": "https"}).json()
        assert st["mode"] == "server" and st["url"] == "https://cti.example.ts.net/"
        assert st["signin_url"] == f"https://cti.example.ts.net/auth?token={tok}" and st["qr"].startswith("data:image/svg")
        assert c.post("/api/remote", json={"enabled": False}, headers=W).status_code == 400
        new = c.post("/api/remote/token", headers=W).json()["token"]
        assert new != tok
        assert c.get("/api/status").status_code == 401  # old cookie no longer valid


def test_allowed_hosts_in_server_mode(tmp_path):
    app = create_app(tmp_path / "h.db", background=False, server=True, allowed_hosts=["cti.example.ts.net"])
    with TestClient(app) as c:
        assert c.get("/healthz", headers={"Host": "evil.example"}).status_code == 400
        assert c.get("/healthz", headers={"Host": "cti.example.ts.net"}).status_code == 200


def test_desktop_mode_unchanged(tmp_path):
    app = create_app(tmp_path / "d.db", background=False)
    with TestClient(app) as c:  # the test client counts as "this Mac"
        assert c.get("/api/status").status_code == 200
        assert c.get("/api/settings").json()["server"] is False


def test_security_headers(app):
    with TestClient(app) as c:
        for path in ("/login", "/healthz", "/static/app.js"):
            h = c.get(path).headers
            assert h["referrer-policy"] == "no-referrer" and h["x-frame-options"] == "DENY"
            assert "frame-ancestors 'none'" in h["content-security-policy"] and h["x-content-type-options"] == "nosniff"
