"""Configuration transfer and transactional previews."""
import json
from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException

from . import catalog, fetcher, watches
from .settings import DEFAULTS as SETTING_DEFAULTS, get_settings, merged_settings


def _terms(v: Any) -> list[str]:
    if isinstance(v, str):
        v = v.splitlines()
    seen, out = set(), []
    for t in v or []:
        t = str(t).strip()
        if t and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t[:200])
    return out[:500]

def export_config(db) -> dict:
    feeds = [dict(r) | {"enabled": bool(r["enabled"])} for r in db.query("SELECT name, url, category, enabled FROM feeds ORDER BY category, name")]
    lists = [
        {"id": r["id"], "name": r["name"], "color": r["color"], "priority": r["priority"], "terms": json.loads(r["terms"]), "enabled": bool(r["enabled"])}
        for r in db.query("SELECT * FROM keyword_lists ORDER BY position, id")
    ]
    return {"app": "turmfalke", "version": 1, "exported": fetcher.now_iso(), "settings": get_settings(db), "feeds": feeds,
            "catalog": db.catalog.changes | db.catalog.held, "collections": db.catalog.names, "keyword_lists": lists, "watches": watches.export(db)}

def apply_import(db, wake, body, preview):
    if body.get("app") not in ("turmfalke", "kestrel", "windhover", "cti-workbench"):
        raise HTTPException(400, "This is not a Turmfalke config export")
    try:
        with db.catalog_transaction() as (c, pending):
            previous = get_settings(db)
            previous_interval = previous["refresh_minutes"]
            snapshot = db.catalog
            if "catalog" in body:
                snapshot = catalog.save(c, snapshot.changes | body["catalog"], sorted(set(snapshot.names + catalog.strings(body.get("collections", [])))),
                                        current=snapshot)
            result = _import_config(db, c, body, snapshot)
            incoming = body.get("catalog", {})
            result.update(
                added_entities=sum(k not in db.catalog.records for k in incoming),
                updated_entities=sum(k in db.catalog.records and snapshot.records[k] != db.catalog.records[k] for k in incoming),
                added_collections=len(set(snapshot.collections) - set(db.catalog.collections)),
                changed_settings=[k for k, v in get_settings(db).items() if previous.get(k) != v],
            )
            if preview:
                c.rollback()
                return result
            pending["catalog"] = snapshot
    except (ValueError, TypeError, AttributeError, OverflowError) as exc:
        raise HTTPException(400, f"Invalid configuration: {exc}") from None
    if get_settings(db)["refresh_minutes"] != previous_interval:
        wake.set()
    return result

def _import_config(db, c, body, snapshot):
    replace_lists = bool(body.get("replace_keyword_lists"))
    added_feeds = updated_lists = added_lists = 0
    skipped = []
    for field, limit in (("feeds", 500), ("keyword_lists", 100), ("watches", 200)):
        entries = body.get(field, [])
        if not isinstance(entries, list) or len(entries) > limit or not all(isinstance(x, dict) for x in entries):
            raise ValueError(f"{field} must contain at most {limit} objects")
    if "settings" in body:
        patch = {k: v for k, v in body["settings"].items() if k in SETTING_DEFAULTS}
        settings = merged_settings(db, patch)
        c.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('settings',?)", (json.dumps(settings),))
    for f in body.get("feeds", []):
        url = str(f.get("url", "")).strip()
        if urlparse(url).scheme not in ("http", "https") or not urlparse(url).hostname:
            raise ValueError(f"Invalid feed URL {url}")
        cur = c.execute(
            "INSERT OR IGNORE INTO feeds(name, url, category, enabled) VALUES(?,?,?,?)",
            (str(f.get("name") or url)[:120], url, str(f.get("category") or "News")[:40], int(bool(f.get("enabled", True)))),
        )
        added_feeds += cur.rowcount
    existing = {r["name"].lower(): r["id"] for r in c.execute("SELECT id, name FROM keyword_lists")}
    incoming = body.get("keyword_lists", [])
    names = {str(kl.get("name", "")).strip()[:80].lower() for kl in incoming}
    if "" in names or len(names) != len(incoming):
        raise ValueError("Keyword list names must be nonempty and unique ignoring case")
    if len(existing) != c.execute("SELECT COUNT(*) FROM keyword_lists").fetchone()[0] and (incoming or replace_lists):
        raise ValueError("Rename duplicate local keyword lists before importing")
    if replace_lists:
        removed = {lid for name, lid in existing.items() if name not in names}
        watches.protect_lists(c, removed)
        c.executemany("DELETE FROM keyword_lists WHERE id=?", [(lid,) for lid in removed])
    list_ids = {}
    for pos, kl in enumerate(incoming):
        name = str(kl.get("name", "")).strip()[:80]
        if not name:
            continue
        vals = (str(kl.get("color") or "#f2b43d")[:20], max(1, min(3, int(kl.get("priority") or 2))),
                json.dumps(_terms(kl.get("terms"))), int(bool(kl.get("enabled", True))))
        if name.lower() in existing:
            c.execute("UPDATE keyword_lists SET color=?, priority=?, terms=?, enabled=? WHERE id=?", (*vals, existing[name.lower()]))
            updated_lists += 1
        else:
            cur = c.execute("INSERT INTO keyword_lists(color, priority, terms, enabled, name, position) VALUES(?,?,?,?,?,?)", (*vals, name, 100 + pos))
            existing[name.lower()] = cur.lastrowid
            added_lists += 1
        if "id" in kl:
            if type(kl["id"]) is not int or kl["id"] in list_ids:
                raise HTTPException(400, "Invalid or duplicate keyword list ID")
            list_ids[kl["id"]] = existing[name.lower()]
    have = {(w["name"].lower(), w["kind"]) for w in c.execute("SELECT name, kind FROM watches")}
    added_watches = 0
    for w in body.get("watches", []):
        name, kind = str(w.get("name", "")).strip(), str(w.get("kind", ""))
        if not name or len(name) > 120:
            raise ValueError("Watch names must be 1–120 characters")
        if (name.lower(), kind) in have:
            skipped.append({"name": name, "kind": kind, "reason": "Already exists"})
            continue
        try:
            spec = watches.clean_spec(kind, w.get("spec") or {}, snapshot)
            for item in watches.list_items(spec):
                if item["id"] not in list_ids:
                    raise HTTPException(400, f"Missing keyword list mapping for {name}")
                item["id"] = list_ids[item["id"]]
            watches.insert_watch(c, name, kind, spec, bool(w.get("enabled", True)))
            have.add((name.lower(), kind))
            added_watches += 1
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError(f"Watch {name}: {exc}") from None
    return {"removed_lists": len(removed) if replace_lists else 0, "added_feeds": added_feeds, "added_lists": added_lists, "updated_lists": updated_lists, "added_watches": added_watches,
            "skipped_feeds": len(body.get("feeds", [])) - added_feeds, "skipped_watches": skipped,
            "skipped_watch_count": len(skipped)}

