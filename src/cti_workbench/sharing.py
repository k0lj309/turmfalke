"""Share a story with MISP or as a STIX 2.1 file, after the user has reviewed it.

Nothing is sent automatically: draft() proposes, the user edits the list in the browser,
and only the reviewed list comes back to be sent or exported.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Body, HTTPException

from . import __version__, ioc
from .db import Database
from .fetcher import now_iso

MAX_ITEMS = 2000
# Order in the review list. Names come from the catalog, the rest is found in the text.
NAMES = ("actor", "malware", "ransomware", "product")
INDICATORS = ("cve", "attack", "ipv4", "ipv6", "domain", "url", "email", "asn", "sha256", "sha1", "md5")
# Kinds that make sense for detection (MISP to_ids / STIX indicator). A CVE or an ASN never does.
DETECTABLE = {"ipv4", "ipv6", "domain", "url", "email", "sha256", "sha1", "md5"}

# kind -> (MISP attribute type, category)
MISP_TYPES = {
    "actor": ("threat-actor", "Attribution"),
    "malware": ("malware-type", "Payload delivery"),
    "ransomware": ("malware-type", "Payload delivery"),
    "product": ("text", "External analysis"),
    "cve": ("vulnerability", "External analysis"),
    "attack": ("text", "External analysis"),
    "ipv4": ("ip-dst", "Network activity"),
    "ipv6": ("ip-dst", "Network activity"),
    "domain": ("domain", "Network activity"),
    "url": ("url", "Network activity"),
    "email": ("email", "Payload delivery"),
    "asn": ("AS", "Network activity"),
    "sha256": ("sha256", "Payload delivery"),
    "sha1": ("sha1", "Payload delivery"),
    "md5": ("md5", "Payload delivery"),
}
COMMENTS = {"product": "Product or vendor", "attack": "MITRE ATT&CK technique", "ransomware": "Ransomware group"}

# TLP 2.0: colour in MISP, and the marking the STIX specification authors published for it
TLP = {
    "clear": ("#FFFFFF", "94868c89-83c2-464b-929b-a1a8aa3c8487"),
    "green": ("#33FF00", "bab4a63c-aed9-4cf5-a766-dfca5abac2bb"),
    "amber": ("#FFC000", "55d920b0-5e8b-4f79-9ee9-91f868d9b421"),
    "amber+strict": ("#FFC000", "939a9414-2ddd-4d32-a0cd-375ea402b003"),
    "red": ("#FF2B2B", "e828b379-4e03-4974-9ac4-e53a884c97c1"),
}
# MISP galaxies in which a name may be looked up; the first match wins.
GALAXIES = {
    "actor": ("mitre-intrusion-set", "threat-actor"),
    "malware": ("mitre-malware", "mitre-tool", "malpedia"),
    "ransomware": ("ransomware",),
    "attack": ("mitre-attack-pattern",),
}

NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/k0lj309/turmfalke")
STIX_SCO_NS = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # fixed by the STIX 2.1 specification
STIX_EPOCH = "2020-01-01T00:00:00.000Z"  # shared objects (actors, CVEs) always look the same


def client(verify: bool) -> httpx.AsyncClient:
    # No redirects: the API key must only ever reach the configured address.
    return httpx.AsyncClient(timeout=60, verify=verify, follow_redirects=False)


# --- connection ---------------------------------------------------------------------------
# Kept apart from the settings, because those are sent to the browser and exported.

def connection(db: Database) -> dict:
    return {"url": "", "key": "", "verify_tls": True} | json.loads(db.get_meta("misp") or "{}")


def public(conn: dict) -> dict:
    return {"url": conn["url"], "has_key": bool(conn["key"]), "verify_tls": conn["verify_tls"]}


def save_connection(db: Database, body: dict) -> dict:
    old = connection(db)
    url = str(body.get("url", old["url"])).strip().rstrip("/")
    if url:
        parts = urlparse(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.query or parts.fragment:
            raise HTTPException(400, "Enter the address of your MISP, e.g. https://misp.example.org")
    key = str(body.get("key") or "").strip()
    if key and not (key.isascii() and key.isalnum()):
        raise HTTPException(400, "A MISP API key only has letters and digits")
    if not key and url == old["url"]:
        key = old["key"]  # left empty: keep it. A new address needs its key again.
    conn = {"url": url, "key": key if url else "", "verify_tls": bool(body.get("verify_tls", old["verify_tls"]))}
    db.set_meta("misp", json.dumps(conn))
    return conn


async def call(conn: dict, method: str, path: str, body: Any = None, missing_ok: bool = False) -> Any:
    if not conn["url"] or not conn["key"]:
        raise HTTPException(400, "Connect MISP first: Settings → Sharing")
    try:
        async with client(conn["verify_tls"]) as http:
            r = await http.request(method, conn["url"] + path, json=body,
                                   headers={"Authorization": conn["key"], "Accept": "application/json", "User-Agent": f"turmfalke/{__version__}"})
    except httpx.HTTPError as exc:
        hint = " If it uses its own certificate, turn off “Check the certificate”." if "CERTIFICATE" in str(exc).upper() else ""
        raise HTTPException(502, f"MISP can't be reached ({type(exc).__name__}).{hint}") from None
    if missing_ok and r.status_code == 404:
        return None
    if r.is_redirect:
        raise HTTPException(502, "MISP redirects to another address. Enter the final address in Settings → Sharing.")
    try:
        data = r.json()
    except ValueError:
        data = None
    if r.status_code in (401, 403) and not (isinstance(data, dict) and data.get("errors")):
        raise HTTPException(502, "MISP refused the API key, or its user may not do this")
    if r.status_code >= 400 or not isinstance(data, (dict, list)):
        detail = data.get("errors") or data.get("message") if isinstance(data, dict) else ""
        raise HTTPException(502, f"MISP answered with an error (HTTP {r.status_code}) {json.dumps(detail) if detail else ''}".strip()[:500])
    return data


# --- links and warnings from MISP -----------------------------------------------------------

def _plain(name: str) -> str:
    return "".join(c for c in name.casefold() if c.isalnum())


_galaxies: dict[str, tuple[float, dict]] = {}  # MISP address -> (loaded, index)


async def galaxies(conn: dict) -> dict[str, dict[str, set[str]]]:
    """galaxy type -> name or MITRE ID -> tags. Large but rarely changing, so kept for an hour."""
    hit = _galaxies.get(conn["url"])
    if hit and time.monotonic() - hit[0] < 3600:
        return hit[1]
    known = {g["Galaxy"]["type"]: g["Galaxy"]["id"] for g in await call(conn, "GET", "/galaxies/index")}
    index: dict[str, dict[str, set[str]]] = {}
    for typ in {t for types in GALAXIES.values() for t in types} & set(known):
        names = index[typ] = {}
        for row in await call(conn, "POST", f"/galaxy_clusters/index/{known[typ]}", {"limit": 10000}):
            cluster = row["GalaxyCluster"]
            name, _, mitre = cluster["value"].rpartition(" - ") if typ.startswith("mitre-") else (cluster["value"], "", "")
            for key in {_plain(name), mitre} - {""}:
                names.setdefault(key, set()).add(cluster["tag_name"])
    _galaxies[conn["url"]] = (time.monotonic(), index)
    return index


def link(index: dict, db: Database, kind: str, value: str) -> str | None:
    """The galaxy tag for a name. Never a guess: only the MITRE ID or exactly the same name, and
    only when a single entry has it."""
    if kind == "attack":
        keys = [value]
    elif kind == "actor":
        mitre = next((e.mitre for e in db.catalog.by_id.values() if e.type == "actor" and e.name == value), "")
        keys = [mitre] if mitre else [_plain(value)]
    else:
        keys = [_plain(value)]
    for typ in GALAXIES.get(kind, ()):
        for key in keys:
            tags = index.get(typ, {}).get(key, set()) if key else set()
            if len(tags) == 1:
                return next(iter(tags))
    return None


async def enrich(db: Database, items: list[dict]) -> dict:
    """Links and warnings to show in the review. Hints only, so a failure never blocks sharing."""
    conn, out = connection(db), {"links": [], "warnings": [], "lists": None, "error": None}
    try:
        index = await galaxies(conn)
        for i in items:
            if tag := link(index, db, i["kind"], i["value"]):
                out["links"].append({"kind": i["kind"], "value": i["value"], "label": tag.split('"')[1] if '"' in tag else tag})
        lists = (await call(conn, "GET", "/warninglists")).get("Warninglists", [])
        out["lists"] = sum(bool(x["Warninglist"]["enabled"]) for x in lists)
        values = [i["value"] for i in items if i["kind"] in DETECTABLE]
        if out["lists"] and values:
            found = await call(conn, "POST", "/warninglists/checkValue", values)
            if isinstance(found, dict):  # an empty list when nothing matches
                out["warnings"] = [{"value": v, "lists": [str(x["name"])[:120] for x in hits][:5]} for v, hits in found.items()]
    except HTTPException as exc:
        out["error"] = exc.detail
    except (KeyError, TypeError, AttributeError, ValueError):
        out["error"] = "MISP sent an unexpected answer"
    return out


# --- draft and review ---------------------------------------------------------------------

def draft(db: Database, art: dict, found: dict[str, list[str]], text: str) -> dict:
    """What could be shared. Names only mentioned in the full text start unticked: they are often
    just background. So do products. Nothing starts as "use for detection"."""
    head = db.catalog.matcher.find(f"{art['title']}\n{art['summary']}", art["source"])
    everywhere = head | db.catalog.matcher.find(text, art["source"])
    ignored = {(r["kind"], r["value"]) for r in db.query("SELECT kind, value FROM share_ignored")}
    items = []
    for eid in everywhere:
        e = db.catalog.by_id[eid]
        items.append({"kind": e.type, "value": e.name, "on": eid in head and e.type != "product", "detect": False})
    items.sort(key=lambda i: (NAMES.index(i["kind"]), not i["on"], i["value"].lower()))
    hidden = 0
    for kind in INDICATORS:
        for value in found.get(kind, []):
            if (kind, value) in ignored:
                hidden += 1
            else:
                items.append({"kind": kind, "value": value, "on": True, "detect": False})
    row = db.one("SELECT event_id, url, sent, review FROM misp_events WHERE article = ?", (art["id"],))
    last = json.loads(row["review"]) if row else {}
    if last:  # start from what was sent, not from the suggestions again
        before = {(i["kind"], i["value"]): i for i in last["items"]}
        for i in items:
            old = before.pop((i["kind"], normalize(i["kind"], i["value"]) if i["kind"] in INDICATORS else i["value"]), None)
            i["on"] = bool(old)
            if old:
                i |= {"detect": old["detect"], "link": old["link"]}
        items += [i | {"on": True} for i in before.values()]
    return {"title": last.get("title", art["title"]), "link": art["link"], "items": items[:MAX_ITEMS], "ignored": hidden,
            "tlp": last.get("tlp"), "tags": last.get("tags", []),
            "sent": {k: row[k] for k in ("event_id", "url", "sent")} if row else None, "misp": public(connection(db))}


def normalize(kind: str, value: str) -> str:
    value = ioc.refang(value.strip())
    if kind == "cve" or kind == "asn" or kind == "attack":
        return value.upper()
    return value if kind == "url" else value.lower()


def reviewed(body: dict) -> dict:
    """Check the list that comes back from the browser. One wrong entry stops everything."""
    tlp = str(body.get("tlp") or "")
    if tlp and tlp not in TLP:
        raise HTTPException(400, "Unknown TLP level")
    tags = body.get("tags", [])
    if not isinstance(tags, list) or len(tags) > 20:
        raise HTTPException(400, "At most 20 tags")
    tags = list(dict.fromkeys(" ".join(str(t).split()) for t in tags if str(t).strip()))
    for t in tags:
        if len(t) > 100 or t.lower().startswith(("tlp:", "misp-galaxy:")):
            raise HTTPException(400, f"“{t[:80]}” can't be used as a tag. Choose TLP from the list above.")
    title = " ".join(str(body.get("title", "")).split())[:500]
    if not title:
        raise HTTPException(400, "Enter a title")
    raw = body.get("items")
    if not isinstance(raw, list) or len(raw) > MAX_ITEMS or not all(isinstance(i, dict) for i in raw):
        raise HTTPException(400, f"At most {MAX_ITEMS} entries")
    out: dict[tuple[str, str], dict] = {}
    for item in raw:
        kind, value = str(item.get("kind", "")), str(item.get("value", "")).strip()
        if kind in NAMES:
            if not value or len(value) > 120:
                raise HTTPException(400, "A name is empty or too long")
        elif kind in INDICATORS:
            if len(value) > 2048 or ioc.detect_type(value) != kind:
                raise HTTPException(400, f"“{value[:80]}” is not a valid {kind}")
            value = normalize(kind, value)
        else:
            raise HTTPException(400, "Unknown kind of entry")
        entry = out.setdefault((kind, value), {"kind": kind, "value": value, "detect": False, "link": bool(item.get("link", True))})
        entry["detect"] |= bool(item.get("detect")) and kind in DETECTABLE
    if not out:
        raise HTTPException(400, "Nothing is selected")
    return {"title": title, "tlp": tlp, "tags": tags, "items": list(out.values())}


# --- MISP ---------------------------------------------------------------------------------

def _attr_uuid(event: str, misp_type: str, value: str) -> str:
    """Same value, same attribute: sending again updates instead of duplicating."""
    return str(uuid.uuid5(uuid.UUID(event), f"{misp_type}|{value}"))


def misp_event(event: str, title: str, art: dict, items: list[dict]) -> dict:
    def attribute(misp_type, category, value, to_ids=False, comment=""):
        return {"uuid": _attr_uuid(event, misp_type, value), "type": misp_type, "category": category, "value": value,
                "to_ids": to_ids, "comment": comment, "distribution": "5"}  # 5 = same as the event

    attributes = [attribute("link", "External analysis", art["link"], comment=f"Source: {art['source']}")]
    for i in items:
        misp_type, category = MISP_TYPES[i["kind"]]
        value = i["value"].removeprefix("AS") if i["kind"] == "asn" else i["value"]  # MISP stores the bare number
        attributes.append(attribute(misp_type, category, value, i["detect"], COMMENTS.get(i["kind"], "")))
    return {"uuid": event, "info": title, "date": art["published"][:10], "published": False,
            "distribution": "0",      # your organisation only
            "threat_level_id": "4",   # undefined
            "analysis": "0",          # initial
            "Attribute": list({a["uuid"]: a for a in attributes}.values())}


async def send(db: Database, art: dict, review: dict) -> dict:
    conn = connection(db)
    links = {}
    if any(i["link"] and i["kind"] in GALAXIES for i in review["items"]):
        try:
            index = await galaxies(conn)
            links = {(i["kind"], i["value"]): tag for i in review["items"] if i["link"] and (tag := link(index, db, i["kind"], i["value"]))}
        except (HTTPException, KeyError, TypeError, AttributeError):
            pass  # goes out as plain text instead
    items = [i for i in review["items"] if (i["kind"], i["value"]) not in links]
    wanted = list(dict.fromkeys(([f"tlp:{review['tlp']}"] if review["tlp"] else []) + review["tags"] + list(links.values())))
    title = review["title"]
    row = db.one("SELECT uuid, url, attributes, tags FROM misp_events WHERE article = ?", (art["id"],))
    known = row["uuid"] if row and row["url"] == conn["url"] else None
    existing = (await call(conn, "GET", f"/events/view/{known}", missing_ok=True) or {}).get("Event") if known else None
    # Deleted in MISP: it blocks that ID for good, so start over with a new one.
    event = known if existing else str(uuid.uuid4())
    payload = misp_event(event, title, art, items)
    our_tags = set(json.loads(row["tags"])) if existing else set()
    theirs = {t["name"]: t["id"] for t in (existing or {}).get("Tag", [])}
    kept_tlp = next((t for t in theirs if t.lower().startswith("tlp:") and t not in our_tags), None)
    if kept_tlp:  # someone set the TLP in MISP: that decision stands, and two would contradict each other
        wanted = [t for t in wanted if not t.startswith("tlp:")]
    payload["Tag"] = [{"name": t} | ({"colour": TLP[t[4:]][0]} if t.startswith("tlp:") else {}) for t in wanted]
    if existing:
        keep = {a["uuid"] for a in payload["Attribute"]}
        ours = set(json.loads(row["attributes"]))  # not recognised by value: MISP may rewrite those
        for a in existing.get("Attribute", []):
            if a["uuid"] in ours - keep:  # unticked since last time; leave everything added in MISP alone
                payload["Attribute"].append({k: a[k] for k in ("uuid", "type", "category", "value", "to_ids")} | {"deleted": True})
        for field in ("distribution", "threat_level_id", "analysis", "date"):
            payload[field] = existing[field]  # may have been changed in MISP
        await call(conn, "POST", f"/events/edit/{event}", {"Event": payload})
        for name in our_tags - set(wanted):  # an edit only ever adds tags
            if name in theirs:
                await call(conn, "POST", f"/events/removeTag/{existing['id']}/{theirs[name]}")
    else:
        await call(conn, "POST", "/events/add", {"Event": payload})
    saved = (await call(conn, "GET", f"/events/view/{event}"))["Event"]
    current = [a["uuid"] for a in payload["Attribute"] if not a.get("deleted")]
    tags_now = {t["name"] for t in saved.get("Tag", [])}
    our_tags = [t for t in wanted if t in tags_now and (t in our_tags or t not in theirs)]
    with db.tx() as c:
        c.execute("INSERT OR REPLACE INTO misp_events(article, uuid, event_id, url, sent, attributes, tags, review) VALUES(?,?,?,?,?,?,?,?)",
                  (art["id"], event, str(saved["id"]), conn["url"], now_iso(), json.dumps(current), json.dumps(our_tags), json.dumps(review)))
    stored = {a["uuid"] for a in saved.get("Attribute", [])}
    rejected = [a["value"] for a in payload["Attribute"] if not a.get("deleted") and a["uuid"] not in stored]
    rejected += [t for t in wanted if t not in tags_now]
    return {"event_id": str(saved["id"]), "link": f"{conn['url']}/events/view/{saved['id']}", "updated": bool(existing),
            "attributes": len(current) - sum(u not in stored for u in current), "links": len(set(links.values()) & tags_now), "kept_tlp": kept_tlp,
            "rejected": rejected[:20], "was_published": bool(existing and existing.get("published"))}


# --- STIX 2.1 -----------------------------------------------------------------------------

def _stamp(iso: str) -> str:
    return datetime.fromisoformat(iso).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _observable(kind: str, value: str) -> dict:
    """STIX cyber observable. Its ID follows from its content, as the specification asks."""
    simple = {"ipv4": "ipv4-addr", "ipv6": "ipv6-addr", "domain": "domain-name", "url": "url", "email": "email-addr"}
    if kind in simple:
        typ, content = simple[kind], {"value": value}
    elif kind == "asn":
        typ, content = "autonomous-system", {"number": int(value[2:])}
    else:
        typ, content = "file", {"hashes": {{"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}[kind]: value}}
    sid = uuid.uuid5(STIX_SCO_NS, json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    return {"type": typ, "spec_version": "2.1", "id": f"{typ}--{sid}", **content}


def _pattern(obs: dict) -> str:
    def quoted(v):
        return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"

    if obs["type"] == "file":
        algorithm, digest = next(iter(obs["hashes"].items()))
        return f"[file:hashes.'{algorithm}' = {quoted(digest)}]"
    return f"[{obs['type']}:value = {quoted(obs['value'])}]"


def stix_bundle(db: Database, art: dict, review: dict) -> dict:
    title, items = review["title"], review["items"]
    published = _stamp(art["published"])
    mitre = {e.name: e.mitre for e in db.catalog.by_id.values() if e.mitre}

    def domain_object(typ: str, name: str, created: str = STIX_EPOCH, key: str = "", **more) -> dict:
        return {"type": typ, "spec_version": "2.1", "id": f"{typ}--{uuid.uuid5(NS, f'{typ}|{key or name}')}",
                "created": created, "modified": created, "name": name, **more}

    objects: list[dict] = []
    for i in items:
        kind, value = i["kind"], i["value"]
        if kind == "actor":
            refs = {"external_references": [{"source_name": "mitre-attack", "external_id": mitre[value]}]} if value in mitre else {}
            objects.append(domain_object("intrusion-set", value, **refs))
        elif kind in ("malware", "ransomware"):
            objects.append(domain_object("malware", value, is_family=True, **({"malware_types": ["ransomware"]} if kind == "ransomware" else {})))
        elif kind == "product":
            sid = uuid.uuid5(STIX_SCO_NS, json.dumps({"name": value}, separators=(",", ":"), ensure_ascii=False))
            objects.append({"type": "software", "spec_version": "2.1", "id": f"software--{sid}", "name": value})
        elif kind == "cve":
            objects.append(domain_object("vulnerability", value, external_references=[{"source_name": "cve", "external_id": value}]))
        elif kind == "attack":
            objects.append(domain_object("attack-pattern", value, external_references=[{"source_name": "mitre-attack", "external_id": value}]))
        else:
            obs = _observable(kind, value)
            objects.append(obs)
            if i["detect"]:
                indicator = domain_object("indicator", value, published, key=f"{art['link']}|{kind}|{value}", pattern=_pattern(obs), pattern_type="stix", valid_from=published)
                relation = {"type": "relationship", "spec_version": "2.1", "id": f"relationship--{uuid.uuid5(NS, indicator['id'] + obs['id'])}", "created": published,
                            "modified": published, "relationship_type": "based-on", "source_ref": indicator["id"], "target_ref": obs["id"]}
                objects += [indicator, relation]
    objects = list({o["id"]: o for o in objects}.values())
    report = domain_object("report", title, published, key=art["link"], published=published, report_types=["threat-report"],
                           external_references=[{"source_name": art["source"], "url": art["link"]}], object_refs=[o["id"] for o in objects])
    report["modified"] = max(published, _stamp(now_iso()))  # a corrected export replaces the earlier one
    if review["tags"]:
        report["labels"] = review["tags"]
    objects.insert(0, report)
    if review["tlp"]:
        marking = f"marking-definition--{TLP[review['tlp']][1]}"
        for o in objects:
            o["object_marking_refs"] = [marking]
        objects.append({"type": "marking-definition", "spec_version": "2.1", "id": marking, "created": "2022-10-01T00:00:00.000Z", "name": f"TLP:{review['tlp'].upper()}",
                        "extensions": {"extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d": {"extension_type": "property-extension", "tlp_2_0": review["tlp"]}}})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


# --- routes -------------------------------------------------------------------------------

def router(db: Database, extract: Callable[[str], Awaitable[dict]]) -> APIRouter:
    """extract(article id) -> {"iocs", "text", "error"}, reading the full page if needed."""
    r = APIRouter()
    sending = asyncio.Lock()  # a double click must not create two events

    def article(aid: str) -> dict:
        row = db.one("SELECT a.id, a.title, a.link, a.summary, a.published, f.name AS source FROM articles a JOIN feeds f ON f.id = a.feed_id WHERE a.id = ?", (aid,))
        if not row:
            raise HTTPException(404, "article not found")
        return dict(row)

    @r.get("/api/misp")
    def get_connection():
        return public(connection(db))

    @r.put("/api/misp")
    def put_connection(body: dict = Body(...)):
        return public(save_connection(db, body))

    @r.post("/api/misp/test")
    async def test_connection():
        info = await call(connection(db), "GET", "/servers/getVersion")
        return {"version": str(info.get("version", "?"))[:40]}

    @r.get("/api/articles/{aid}/share")
    async def get_draft(aid: str):
        art = article(aid)
        found = await extract(aid)
        return draft(db, art, found["iocs"], found["text"]) | {"error": found["error"]}

    @r.post("/api/articles/{aid}/share/misp")
    async def send_to_misp(aid: str, body: dict = Body(...)):
        art = article(aid)
        review = reviewed(body)
        async with sending:
            return await send(db, art, review)

    @r.post("/api/share/enrich")
    async def enrich_items(body: dict = Body(...)):
        """Which entries MISP can link, and which are on its warning lists. Looks up, stores nothing."""
        return await enrich(db, reviewed(body | {"title": "-"})["items"])

    @r.post("/api/articles/{aid}/share/stix")
    def export_stix(aid: str, body: dict = Body(...)):
        art = article(aid)
        return stix_bundle(db, art, reviewed(body))

    @r.get("/api/share/ignored")
    def get_ignored():
        return {"items": [dict(x) for x in db.query("SELECT kind, value FROM share_ignored ORDER BY value")]}

    @r.post("/api/share/ignored")
    def change_ignored(body: dict = Body(...)):
        kind, value = str(body.get("kind", "")), str(body.get("value", "")).strip()
        if kind not in INDICATORS or not value or len(value) > 2048:
            raise HTTPException(400, "Only indicators can be ignored")
        with db.tx() as c:
            if body.get("ignore", True):
                c.execute("INSERT OR IGNORE INTO share_ignored(kind, value) VALUES(?, ?)", (kind, value))
            else:
                c.execute("DELETE FROM share_ignored WHERE kind = ? AND value = ?", (kind, value))
        return get_ignored()

    return r
