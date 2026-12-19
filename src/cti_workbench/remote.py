"""Phone access over Tailscale: a second listener on the Mac's Tailscale IP,
guarded by a secret token that is exchanged once for a cookie."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import logging
import os
import secrets
import shutil
import subprocess
import time

import uvicorn

from .db import Database

log = logging.getLogger("cti_workbench")
COOKIE = "ctiwb_token"
LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost", "testclient"}
_ts_cache: dict = {"at": 0.0, "info": None}


def tailscale_info(max_age: float = 30) -> dict:
    """{installed, running, ip, dns, hostname} from `tailscale status --json`."""
    if _ts_cache["info"] and time.time() - _ts_cache["at"] < max_age:
        return _ts_cache["info"]
    app_cli = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
    exe = shutil.which("tailscale") or (app_cli if os.path.exists(app_cli) else None)
    info = {"installed": bool(exe), "running": False, "ip": None, "dns": None, "hostname": None, "error": None}
    if exe:
        try:
            out = subprocess.run([exe, "status", "--json"], capture_output=True, text=True, timeout=5)
            data = json.loads(out.stdout or "{}")
            me = data.get("Self") or {}
            info["running"] = data.get("BackendState") == "Running"
            info["ip"] = next((ip for ip in me.get("TailscaleIPs", []) if "." in ip), None)
            info["dns"] = (me.get("DNSName") or "").rstrip(".") or None
            info["hostname"] = me.get("HostName")
        except Exception as exc:  # not logged in, daemon down, ...
            info["error"] = f"{type(exc).__name__}: {exc}"[:200]
    _ts_cache.update(at=time.time(), info=info)
    return info


def get_token(db: Database) -> str:
    tok = db.get_meta("remote_token")
    if not tok:
        tok = new_token(db)
    return tok


def new_token(db: Database) -> str:
    tok = secrets.token_urlsafe(24)
    db.set_meta("remote_token", tok)
    return tok


def token_ok(db: Database, presented: str | None) -> bool:
    return bool(presented) and hmac.compare_digest(presented, get_token(db))


class _QuietServer(uvicorn.Server):
    """Second server: leaves Ctrl+C handling to the main one."""

    @contextlib.contextmanager
    def capture_signals(self):
        yield


class RemoteListener:
    def __init__(self, app, port: int):
        self.app, self.port = app, port
        self.server: _QuietServer | None = None
        self.task: asyncio.Task | None = None
        self.ip: str | None = None
        self.error: str | None = None

    @property
    def running(self) -> bool:
        return bool(self.task and not self.task.done() and self.server and self.server.started)

    async def start(self, ip: str) -> None:
        await self.stop()
        self.error = None
        cfg = uvicorn.Config(self.app, host=ip, port=self.port, lifespan="off", log_level="warning", access_log=False)
        self.server = _QuietServer(cfg)
        self.ip = ip
        self.task = asyncio.create_task(self.server.serve())
        for _ in range(50):  # wait up to 5 s for the socket
            await asyncio.sleep(0.1)
            if self.server.started or self.task.done():
                break
        if self.task.done() and not self.server.started:
            exc = self.task.exception() if not self.task.cancelled() else None
            self.error = f"could not listen on {ip}:{self.port}" + (f" ({exc})" if exc else "")
            log.warning(self.error)

    async def stop(self) -> None:
        if self.server and self.task and not self.task.done():
            self.server.should_exit = True
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self.task, timeout=5)
        self.server = self.task = None
        self.ip = None


def qr_data_uri(text: str) -> str:
    import segno

    return segno.make(text, error="m").svg_data_uri(scale=6, dark="#141413", light="#ffffff", border=3)
