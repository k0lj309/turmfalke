"""Daily backups of the database and the configuration (keeps the last 14)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .db import Database

KEEP = 14


def backup_dir(db: Database) -> Path | None:
    if db.path == ":memory:":
        return None
    return Path(db.path).parent / "backups"


def make_backup(db: Database, config: dict) -> dict:
    """Online SQLite backup (safe while the app runs) + config JSON, one pair per day."""
    folder = backup_dir(db)
    if folder is None:
        raise RuntimeError("in-memory database: nothing to back up")
    folder.mkdir(parents=True, exist_ok=True)
    day = datetime.now().strftime("%Y-%m-%d")
    target = folder / f"workbench-{day}.db"
    tmp = target.with_suffix(".db.tmp")
    dest = sqlite3.connect(tmp)
    try:
        with db._lock:
            db._conn.backup(dest)
    finally:
        dest.close()
    tmp.replace(target)
    (folder / f"config-{day}.json").write_text(json.dumps(config, indent=2, ensure_ascii=False))
    db.set_meta("last_backup", datetime.now(timezone.utc).replace(microsecond=0).isoformat())
    prune(folder)
    return {"file": str(target), "bytes": target.stat().st_size}


def prune(folder: Path, keep: int = KEEP) -> None:
    for pattern in ("workbench-*.db", "config-*.json"):
        files = sorted(folder.glob(pattern))
        for old in files[:-keep]:
            old.unlink(missing_ok=True)


def list_backups(db: Database) -> list[dict]:
    folder = backup_dir(db)
    if not folder or not folder.exists():
        return []
    out = []
    for f in sorted(folder.glob("workbench-*.db"), reverse=True):
        day = f.stem.removeprefix("workbench-")
        cfg = folder / f"config-{day}.json"
        out.append({"day": day, "db": f.name, "bytes": f.stat().st_size, "config": cfg.name if cfg.exists() else None})
    return out


def last_backup(db: Database) -> datetime | None:
    """When the newest backup in this machine's folder was written. Read from the files, not the
    database: a database copied from another machine carries that machine's backup time."""
    folder = backup_dir(db)
    files = list(folder.glob("workbench-*.db")) if folder and folder.exists() else []
    if not files:
        return None
    return datetime.fromtimestamp(max(f.stat().st_mtime for f in files), timezone.utc).replace(microsecond=0)


def last_backup_iso(db: Database) -> str | None:
    last = last_backup(db)
    return last.isoformat() if last else None


def due(db: Database, hours: int = 20) -> bool:
    last = last_backup(db)  # no backup here yet, e.g. the database was moved to a new machine (homelab)
    return last is None or last < datetime.now(timezone.utc) - timedelta(hours=hours)


def verify(path: Path) -> bool:
    try:
        conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            return {"articles", "feeds", "meta"} <= tables and conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        finally:
            conn.close()
    except sqlite3.Error:
        return False
