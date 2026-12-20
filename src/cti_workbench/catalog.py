"""Per-database entity overrides: edited aliases, custom entities, recognition on/off."""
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
    return asdict(e) | {"exact_case": sorted(e.exact_case), "enabled": True}


class Catalog:
    def __init__(self, changes):
        self.conflicts = {}
        self.changes = {}
        self.held = {}  # stored patches set aside because they conflict; see load()
        self.records = {e.id: record(e) for e in entities.ENTITIES}
        self.by_id = entities.BY_ID.copy()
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
            for key in ("aliases", "skip_sources", "exact_case", "rl_groups"):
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
    try:
        result = Catalog(changes)
    except ValueError:
        good, conflicts = {}, {}
        for eid, patch in changes.items():
            try:
                Catalog(good | {eid: patch})
                good[eid] = patch
            except ValueError as exc:
                conflicts[eid] = str(exc)
        result = Catalog(good)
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


def save(c, changes, *, resolve=False, current=None, drop=()):
    """Validate and store changes. Held patches of `current` stay held unless dropped or replaced."""
    held = {eid: patch for eid, patch in (current.held if current else {}).items()
            if eid not in drop and changes.get(eid, patch) == patch}
    catalog = Catalog({eid: patch for eid, patch in changes.items() if eid not in held})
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
    c.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('catalog',?)", (json.dumps(catalog.changes | held),))
    return catalog


def new_id():
    return "local-" + uuid4().hex


DEFAULT = Catalog({})
