"""Per-database entity overrides and named collections."""
import json
import re
from dataclasses import asdict
from uuid import uuid4

from . import entities


def strings(values):
    if not isinstance(values, list) or len(values) > 100:
        raise ValueError("Provide up to 100 entries per field")
    if any(not isinstance(v, str) or len(v) > 120 for v in values):
        raise ValueError("Each entry must be text of at most 120 characters")
    return list(dict.fromkeys(v.strip() for v in values if v.strip()))


def record(e):
    return asdict(e) | {"exact_case": sorted(e.exact_case), "enabled": True, "tags": [], "collections": []}


class Catalog:
    def __init__(self, changes, names=None):
        self.conflicts = {}
        self.changes = {}
        self.held = {}  # stored patches set aside because they conflict; see load()
        self.records = {e.id: record(e) for e in entities.ENTITIES}
        self.by_id = entities.BY_ID.copy()
        self.names = strings(names or [])
        self.collections = {name: set() for name in self.names}
        if not isinstance(changes, dict) or len(changes) > 2000:
            raise ValueError("Invalid catalog")
        for eid, patch in changes.items():
            if not isinstance(patch, dict):
                raise ValueError("Expected an entity record")
            base = self.records.get(eid)
            if not base:
                if not re.fullmatch("local-[a-f0-9]{32}", eid):
                    raise ValueError("Unknown catalog ID")
                base = record(entities.Entity(eid, "", "actor", []))
            data = base | {k: v for k, v in patch.items() if k in base and k != "id"}
            for key in ("aliases", "tags", "collections", "skip_sources", "exact_case", "rl_groups"):
                data[key] = strings(data[key])
            for key in ("name", "type", "origin", "mitre"):
                if not isinstance(data[key], str) or len(data[key]) > 120:
                    raise ValueError(f"Invalid {key}")
                data[key] = data[key].strip()
            if not data["name"] or data["type"] not in entities.TYPE_LABELS:
                raise ValueError("Choose a name and a valid type")
            if data["mitre"] and not re.fullmatch(r"G\d{4,5}", data["mitre"]):
                raise ValueError("Use a MITRE group ID such as G0007")
            if not all(isinstance(data[k], bool) for k in ("enabled", "match_name")):
                raise ValueError("Invalid matching settings")
            e = entities.Entity(**{k: data[k] for k in entities.Entity.__dataclass_fields__})
            e.exact_case = frozenset(data["exact_case"])
            if not e.terms or any(not re.search(r"\w", t) or (t.startswith("/") and t.endswith("/")) or "*" in t[:-1] for t in e.terms):
                raise ValueError("Use names or aliases with an optional trailing *")
            self.by_id[eid] = e
            self.records[eid] = data
            self.changes[eid] = {k: v for k, v in data.items() if eid not in entities.BY_ID or v != base[k]}
            if not self.changes[eid]:
                del self.changes[eid]
            for name in data["collections"]:
                self.collections.setdefault(name, set()).add(eid)
        terms = {}
        groups = {}
        self.active = []
        for e in self.by_id.values():
            for group in e.rl_groups:
                owner = groups.setdefault(group.lower(), e)
                if owner.id != e.id and (owner.id in changes or e.id in changes):
                    raise ValueError(f"{group} is already assigned to another ransomware group")
            for term in [e.name, *e.aliases]:
                key = entities._norm(term.rstrip("*"))
                owner = terms.setdefault(key, e)
                if owner.id != e.id and (owner.id in changes or e.id in changes):
                    raise ValueError(f"{term} conflicts with {owner.name} / {e.name}")
            if self.records[e.id]["enabled"]:
                self.active.append(e)
        self.matcher = entities.EntityMatcher(self.active)
        self.cache = {}


def load(db):
    changes = json.loads(db.get_meta("catalog") or "{}")
    names = json.loads(db.get_meta("collections") or "[]")
    try:
        result = Catalog(changes, names)
    except ValueError:
        good, conflicts = {}, {}
        for eid, patch in changes.items():
            try:
                Catalog(good | {eid: patch}, names)
                good[eid] = patch
            except ValueError as exc:
                conflicts[eid] = str(exc)
        result = Catalog(good, names)
        result.conflicts = conflicts
        result.held = {eid: changes[eid] for eid in conflicts}
    previous = json.loads(db.get_meta("catalog_defaults") or "{}")
    for eid, patch in result.changes.items():
        if eid in entities.BY_ID and eid not in result.conflicts:
            base = record(entities.BY_ID[eid])
            overlap = [k for k, old in previous.get(eid, {}).items() if k in patch and base.get(k) != old]
            if overlap:
                result.conflicts[eid] = "Built-in fields changed: " + ", ".join(overlap)
    if db.get_meta("catalog_defaults") is None:
        db.set_meta("catalog_defaults", json.dumps(defaults_for(result)))
    return result


def defaults_for(catalog):
    return {eid: {k: v for k, v in record(entities.BY_ID[eid]).items() if k in patch}
            for eid, patch in catalog.changes.items() if eid in entities.BY_ID and isinstance(patch, dict)}


def save(c, changes, names, *, resolve=False, current=None, drop=()):
    """Validate and store changes. Held patches of `current` stay held unless dropped or replaced."""
    held = {eid: patch for eid, patch in (current.held if current else {}).items()
            if eid not in drop and changes.get(eid, patch) == patch}
    catalog = Catalog({eid: patch for eid, patch in changes.items() if eid not in held}, names)
    catalog.held = held
    catalog.conflicts.update({eid: current.conflicts[eid] for eid in held})
    row = c.execute("SELECT value FROM meta WHERE key='catalog_defaults'").fetchone()
    previous = json.loads(row[0]) if row else {}
    defaults = defaults_for(catalog)
    if not resolve:
        for eid, fields in defaults.items():
            overlap = [k for k, old in previous.get(eid, {}).items() if k in fields and fields[k] != old]
            if overlap:
                catalog.conflicts[eid] = "Built-in fields changed: " + ", ".join(overlap)
                fields.update({k: previous[eid][k] for k in overlap})
    defaults |= {eid: previous[eid] for eid in held if eid in previous}
    c.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('catalog_defaults',?)", (json.dumps(defaults),))
    c.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('collections',?)", (json.dumps(catalog.names),))
    from .watches import builder_rows
    for w in c.execute("SELECT name,spec FROM watches WHERE kind='builder'"):
        for row in builder_rows(json.loads(w["spec"])):
            for it in row["items"]:
                if it["t"] == "collection" and it["name"] not in catalog.collections:
                    raise ValueError(f'Collection {it["name"]} is used by {w["name"]}')
    c.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('catalog',?)", (json.dumps(catalog.changes | held),))
    return catalog


def new_id():
    return "local-" + uuid4().hex


DEFAULT = Catalog({})

def organize(c, current, body):
    """Update memberships and references together, including paused watches."""
    from .watches import builder_rows
    changes = current.changes.copy()
    names = set(current.names)
    action = body.get("action")
    name = body.get("name", "").strip()
    if not name or len(name) > 120 or "\n" in name:
        raise ValueError("Enter a name of up to 120 characters")
    if action in ("create", "rename"):
        if name in current.collections:
            raise ValueError("Collection already exists")
        names.add(name)
    if action in ("rename", "delete"):
        old = body.get("old") if action == "rename" else name
        if old not in current.collections:
            raise ValueError("Unknown collection")
        names.discard(old)
        for eid in current.collections[old]:
            entry = current.records[eid]
            members = [n for n in entry["collections"] if n != old]
            if action == "rename":
                members.append(name)
            changes[eid] = entry | {"collections": members}
        if action == "rename":
            for w in c.execute("SELECT id,spec FROM watches WHERE kind='builder'").fetchall():
                spec = json.loads(w["spec"])
                changed = False
                for row in builder_rows(spec):
                    for it in row["items"]:
                        if it["t"] == "collection" and it["name"] == old:
                            it["name"] = name
                            changed = True
                if changed:
                    c.execute("UPDATE watches SET spec=? WHERE id=?", (json.dumps(spec), w["id"]))
    elif action in ("add", "remove"):
        field = body.get("field")
        ids = body.get("ids")
        if field not in ("tags", "collections") or not isinstance(ids, list) or not ids:
            raise ValueError("Select entities and a field")
        if field == "collections" and action == "add":
            names.add(name)
        for eid in ids:
            if eid not in current.records:
                raise ValueError("Unknown entity")
            if eid in current.held:
                raise ValueError(f"Resolve the catalog conflict for {current.records[eid]['name']} under Settings → Data first")
            entry = current.records[eid]
            updated = [v for v in entry[field] if v != name]
            if action == "add":
                updated.append(name)
            changes[eid] = entry | {field: updated}
    elif action != "create":
        raise ValueError("Unknown action")
    return save(c, changes, sorted(names), current=current)
