"""SQLite storage. One file, no ORM: the schema is small."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .defaults import DEFAULT_FEEDS, DEFAULT_KEYWORD_LISTS

SCHEMA = """
CREATE TABLE IF NOT EXISTS feeds (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    url TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL DEFAULT 'News',
    enabled INTEGER NOT NULL DEFAULT 1,
    etag TEXT,
    last_modified TEXT,
    last_fetch TEXT,
    last_status TEXT,
    last_error TEXT
);
CREATE TABLE IF NOT EXISTS articles (
    id TEXT PRIMARY KEY,
    feed_id INTEGER NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    link TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    published TEXT NOT NULL,
    fetched TEXT NOT NULL,
    read INTEGER NOT NULL DEFAULT 0,
    starred INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    content TEXT
);
CREATE INDEX IF NOT EXISTS idx_articles_published ON articles(published);
CREATE INDEX IF NOT EXISTS idx_articles_feed ON articles(feed_id);
CREATE TABLE IF NOT EXISTS keyword_lists (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    color TEXT NOT NULL DEFAULT '#3b82f6',
    priority INTEGER NOT NULL DEFAULT 2,
    terms TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    position INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS kev (
    cve TEXT PRIMARY KEY,
    vendor TEXT,
    product TEXT,
    name TEXT,
    date_added TEXT,
    due_date TEXT,
    ransomware TEXT
);
CREATE TABLE IF NOT EXISTS epss (
    cve TEXT PRIMARY KEY,
    score REAL,
    percentile REAL,
    fetched TEXT
);
CREATE TABLE IF NOT EXISTS ransom_victims (
    id TEXT PRIMARY KEY,
    victim TEXT NOT NULL,
    grp TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    sector TEXT NOT NULL DEFAULT '',
    discovered TEXT NOT NULL,
    domain TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_rv_discovered ON ransom_victims(discovered);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS watches (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,              -- query | entity | ransom | kev
    spec TEXT NOT NULL DEFAULT '{}', -- JSON, depends on kind
    enabled INTEGER NOT NULL DEFAULT 1,
    created TEXT NOT NULL,
    checked TEXT NOT NULL            -- items first seen after this raise alerts
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    watch_id INTEGER NOT NULL REFERENCES watches(id) ON DELETE CASCADE,
    ref TEXT NOT NULL,               -- article id, rv:<victim id> or kev:<CVE>
    title TEXT NOT NULL,
    link TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    happened TEXT NOT NULL,
    created TEXT NOT NULL,
    read INTEGER NOT NULL DEFAULT 0,
    UNIQUE(watch_id, ref)
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created);
CREATE TABLE IF NOT EXISTS misp_events (  -- which MISP event a story was sent to
    article TEXT PRIMARY KEY,
    uuid TEXT NOT NULL,
    event_id TEXT NOT NULL,
    url TEXT NOT NULL,
    sent TEXT NOT NULL,
    attributes TEXT NOT NULL,           -- JSON: UUIDs of the attributes Turmfalke created
    tags TEXT NOT NULL DEFAULT '[]',    -- JSON: tags Turmfalke set
    review TEXT NOT NULL DEFAULT '{}'   -- JSON: the reviewed list, to start from next time
);
CREATE TABLE IF NOT EXISTS share_ignored (  -- indicators never offered for sharing
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (kind, value)
);
"""


# Earlier default list colours -> current palette; each step runs once per database.
PALETTE_MIGRATIONS = [
    ("palette_v2", {"#ef4444": "#e5484d", "#f97316": "#e0772f", "#eab308": "#f2b43d",
                    "#a855f7": "#8e4ec6", "#3b82f6": "#5a7cf0", "#22c55e": "#46a758"}),
    ("palette_v3", {"#d22a2f": "#e5484d", "#f25607": "#e0772f", "#ffc81f": "#f2b43d",
                    "#850aff": "#8e4ec6", "#3d8bfd": "#5a7cf0", "#84b83a": "#46a758"}),
]


def _put_meta(c: sqlite3.Connection, key: str, value: str) -> None:
    """Write a meta value inside the caller's transaction."""
    c.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


class Database:
    """Thin wrapper around one sqlite3 connection shared across threads."""

    def __init__(self, path: Path | str):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._lock = threading.RLock()
        with self.tx() as c:
            c.executescript(SCHEMA)
            for table, fields in {"articles": ["event_seq INTEGER"], "alerts": ["event_seq INTEGER", "suppressed INTEGER DEFAULT 0"],
                                  "watches": ["muted_until TEXT", "last_match TEXT"]}.items():
                cols = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
                for field in fields:
                    if field.split()[0] not in cols:
                        c.execute(f"ALTER TABLE {table} ADD COLUMN {field}")
            c.execute("INSERT OR IGNORE INTO meta VALUES('event_seq','0')")
            for table in ("articles", "alerts"):
                c.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_event ON {table}(event_seq)")
                c.execute(f"""CREATE TRIGGER IF NOT EXISTS notify_{table} AFTER INSERT ON {table}
                    BEGIN
                    UPDATE meta SET value=value+1 WHERE key='event_seq';
                    UPDATE {table} SET event_seq=(SELECT value FROM meta WHERE key='event_seq') WHERE rowid=new.rowid;
                    END""")
            c.execute("""CREATE TRIGGER IF NOT EXISTS suppress_muted AFTER INSERT ON alerts
                WHEN (SELECT muted_until FROM watches WHERE id=new.watch_id) > new.created
                BEGIN UPDATE alerts SET suppressed=1 WHERE id=new.id; END""")
            c.execute("""CREATE TRIGGER IF NOT EXISTS watch_matched AFTER INSERT ON alerts
                BEGIN UPDATE watches SET last_match=new.created WHERE id=new.watch_id; END""")
            c.execute("UPDATE watches SET last_match=(SELECT max(created) FROM alerts WHERE watch_id=watches.id) WHERE last_match IS NULL")
            # when a victim / KEV entry was first seen here ('' = before watches existed)
            for table in ("ransom_victims", "kev"):
                cols = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
                if "seen" not in cols:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN seen TEXT NOT NULL DEFAULT ''")
            # feed health: last good fetch, current error streak, stories in the last good response
            cols = {r[1] for r in c.execute("PRAGMA table_info(feeds)")}
            for col, decl in (("last_ok", "TEXT"), ("fail_since", "TEXT"), ("fails", "INTEGER NOT NULL DEFAULT 0"), ("last_items", "INTEGER")):
                if col not in cols:
                    c.execute(f"ALTER TABLE feeds ADD COLUMN {col} {decl}")
        self._seed()
        self._dedupe_links()
        from .catalog import load
        self.catalog = load(self)

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    @contextmanager
    def catalog_transaction(self):
        """Publish the new matcher and empty article cache only after commit."""
        with self._lock:
            with self.tx() as c:
                pending = {"catalog": self.catalog}
                yield c, pending
            self.catalog = pending["catalog"]

    def query(self, sql: str, params: tuple | list = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def one(self, sql: str, params: tuple | list = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    # --- meta -------------------------------------------------------------
    def get_meta(self, key: str) -> str | None:
        row = self.one("SELECT value FROM meta WHERE key = ?", (key,))
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self.tx() as c:
            _put_meta(c, key, value)

    # --- seed -------------------------------------------------------------
    def _dedupe_links(self) -> None:
        """One row per (feed, link): feeds that re-post an item under a new GUID made duplicates."""
        with self.tx() as c:
            if c.execute("SELECT 1 FROM sqlite_master WHERE name = 'idx_articles_feed_link'").fetchone():
                return
            c.execute(
                "DELETE FROM articles WHERE rowid NOT IN ("
                " SELECT rowid FROM (SELECT rowid, ROW_NUMBER() OVER (PARTITION BY feed_id, link"
                "  ORDER BY starred DESC, (note != '') DESC, read DESC, published ASC, fetched ASC) AS rn FROM articles)"
                " WHERE rn = 1)"
            )
            c.execute("CREATE UNIQUE INDEX idx_articles_feed_link ON articles(feed_id, link)")

    def _migrate_palette(self) -> None:
        """Move keyword lists that still use an earlier default colour to the current palette."""
        for key, mapping in PALETTE_MIGRATIONS:
            if self.get_meta(key):
                continue
            with self.tx() as c:
                for old, new in mapping.items():
                    c.execute("UPDATE keyword_lists SET color = ? WHERE lower(color) = ?", (new, old))
                _put_meta(c, key, "1")

    def _seed(self) -> None:
        if self.get_meta("seeded"):
            self._migrate_palette()
            return
        with self.tx() as c:
            for name, url, category, enabled in DEFAULT_FEEDS:
                c.execute(
                    "INSERT OR IGNORE INTO feeds(name, url, category, enabled) VALUES(?,?,?,?)",
                    (name, url, category, int(enabled)),
                )
            for pos, (name, color, prio, terms) in enumerate(DEFAULT_KEYWORD_LISTS):
                c.execute(
                    "INSERT INTO keyword_lists(name, color, priority, terms, position) VALUES(?,?,?,?,?)",
                    (name, color, prio, json.dumps(terms), pos),
                )
            _put_meta(c, "seeded", "1")
            for key, _ in PALETTE_MIGRATIONS:
                _put_meta(c, key, "1")
