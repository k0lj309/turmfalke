"""Review and share: drafts, MISP events and STIX export. MISP itself is a small stand-in."""
import json
from datetime import datetime, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from cti_workbench import sharing
from cti_workbench.main import create_app

W = {"X-CTIWB": "1"}
KEY = "a" * 40
SHA = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
TEXT = f"LockBit used evil[.]com and hxxps://evil[.]com/a.zip, C2 185.220.101[.]4, hash {SHA}. Exploits CVE-2024-3400 (T1190). Emotet was seen before."


class FakeMisp:
    def __init__(self):
        self.events, self.requests, self.blocked, self.lists_on = {}, [], set(), True
        self.galaxies = {
            "mitre-intrusion-set": [("HAFNIUM - G0125", "")], "threat-actor": [("Sandworm", ""), ("Silk Typhoon", "")],
            "mitre-attack-pattern": [("Exploit Public-Facing Application - T1190", "")],
            "mitre-malware": [("Emotet Loader - S0367", "")], "malpedia": [("Emotet", "a"), ("Emotet", "b")],  # similar, and twice the same
            "ransomware": [("LockBit", "")]}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if request.headers["authorization"] != KEY:
            return httpx.Response(403, json={"message": "Authentication failed"})
        if path == "/servers/getVersion":
            return httpx.Response(200, json={"version": "2.5.0"})
        if path.startswith("/events/view/"):
            e = self.events.get(path.rsplit("/", 1)[1])
            return httpx.Response(200, json={"Event": e}) if e else httpx.Response(404, json={"message": "Invalid event"})
        if path == "/galaxies/index":
            return httpx.Response(200, json=[{"Galaxy": {"id": t, "type": t}} for t in self.galaxies])
        if path.startswith("/galaxy_clusters/index/"):
            typ = path.rsplit("/", 1)[1]
            return httpx.Response(200, json=[{"GalaxyCluster": {"value": v, "tag_name": f'misp-galaxy:{typ}="{v}"{extra}'}} for v, extra in self.galaxies[typ]])
        if path == "/warninglists":
            return httpx.Response(200, json={"Warninglists": [{"Warninglist": {"id": "1", "enabled": self.lists_on}}]})
        if path == "/warninglists/checkValue":
            hits = {v: [{"id": "1", "name": "Known services"}] for v in json.loads(request.content) if v == "evil.com"}
            return httpx.Response(200, json=hits or [])
        if path.startswith("/events/removeTag/"):
            _, eid, tid = path.rsplit("/", 2)
            e = next(e for e in self.events.values() if e["id"] == eid)
            e["Tag"] = [t for t in e["Tag"] if t["id"] != tid]
            return httpx.Response(200, json={"saved": True})
        event = json.loads(request.content)["Event"]
        event["Tag"] = [t | {"id": t["name"].encode().hex()} for t in event.get("Tag", [])]
        if path == "/events/add":
            if event["uuid"] in self.blocked:
                return httpx.Response(403, json={"errors": "Event blocked by event blocklist."})
            self.events[event["uuid"]] = event | {"id": str(len(self.requests))}
        else:
            stored = self.events[event["uuid"]]
            attrs = {a["uuid"]: a for a in stored["Attribute"]} | {a["uuid"]: a for a in event["Attribute"]}
            tags = {t["name"]: t for t in stored["Tag"] + event["Tag"]}  # like MISP: an edit never removes tags
            self.events[event["uuid"]] = stored | event | {"Tag": list(tags.values()),"Attribute": [a for a in attrs.values() if not a.get("deleted")]}
        return httpx.Response(200, json={"Event": self.events[event["uuid"]]})


@pytest.fixture
def misp(monkeypatch):
    fake = FakeMisp()
    monkeypatch.setattr(sharing, "client", lambda verify: httpx.AsyncClient(transport=httpx.MockTransport(fake), follow_redirects=False))
    sharing._galaxies.clear()
    return fake


@pytest.fixture
def client(tmp_path):
    app = create_app(tmp_path / "s.db", background=False)
    now = datetime.now(timezone.utc).isoformat()
    with app.state.db.tx() as c:
        c.execute("INSERT INTO articles(id,title,link,summary,published,fetched,content,feed_id,note) SELECT 'a1','LockBit hits Cisco','https://news.example.org/x','',?,?,?,id,'secret note' FROM feeds WHERE enabled LIMIT 1",
                  (now, now, TEXT))
    with TestClient(app, headers=W) as c:
        yield c


def connect(client, **more):
    return client.put("/api/misp", json={"url": "https://misp.example.org/", "key": KEY} | more)


def values(items, **where):
    return {i["value"] for i in items if all(i[k] == v for k, v in where.items())}


def test_draft_proposes_but_never_preselects_detection(client):
    d = client.get("/api/articles/a1/share").json()
    assert {"evil.com", "https://evil.com/a.zip", "185.220.101.4", SHA, "CVE-2024-3400", "T1190"} <= values(d["items"], on=True)
    assert not values(d["items"], detect=True)
    assert "LockBit" in values(d["items"], on=True)      # in the headline
    assert "Emotet" in values(d["items"], on=False)      # only in the full text
    assert "Cisco" in values(d["items"], kind="product", on=False)
    assert "secret note" not in json.dumps(d)


def test_key_stays_on_the_server(client, misp):
    assert connect(client).json() == {"url": "https://misp.example.org", "has_key": True, "verify_tls": True}
    for path in ("/api/misp", "/api/settings", "/api/admin/export", "/api/articles/a1/share"):
        assert KEY not in client.get(path).text
    assert client.post("/api/misp/test").json() == {"version": "2.5.0"}
    assert client.put("/api/misp", json={"url": "https://misp.example.org", "key": ""}).json()["has_key"]
    assert not client.put("/api/misp", json={"url": "https://other.example.org", "key": ""}).json()["has_key"]  # never to a new address
    for url in ("file:///etc/passwd", "misp.example.org", "https://u:p@misp.example.org"):
        assert client.put("/api/misp", json={"url": url, "key": KEY}).status_code == 400


def test_redirects_are_not_followed(client, monkeypatch):
    seen = []

    def handler(request):
        seen.append(request.url.host)
        return httpx.Response(302, headers={"Location": "https://elsewhere.example.org/"})

    monkeypatch.setattr(sharing, "client", lambda verify: httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False))
    connect(client)
    r = client.post("/api/misp/test")
    assert r.status_code == 502 and "redirects" in r.json()["detail"] and seen == ["misp.example.org"]


def test_send_update_and_keep_misp_edits(client, misp):
    connect(client)
    domain, ip = {"kind": "domain", "value": "evil[.]com", "detect": True}, {"kind": "ipv4", "value": "185.220.101.4"}
    asn = {"kind": "asn", "value": "AS64500"}
    r = client.post("/api/articles/a1/share/misp", json={"title": "Reviewed", "items": [domain, ip, asn]}).json()
    (event,) = misp.events.values()
    assert not r["updated"] and r["attributes"] == 4 and not r["rejected"]  # plus the link to the story
    assert event["published"] is False and event["distribution"] == "0" and event["info"] == "Reviewed"
    assert {(a["type"], a["value"], a["to_ids"]) for a in event["Attribute"]} == {
        ("link", "https://news.example.org/x", False), ("domain", "evil.com", True), ("ip-dst", "185.220.101.4", False), ("AS", "64500", False)}
    assert "secret note" not in json.dumps(event)

    event["Attribute"].append({"uuid": "11111111-1111-4111-8111-111111111111", "type": "domain", "category": "Network activity", "value": "by-hand.example", "to_ids": False})
    event["distribution"] = "1"
    event["Attribute"] = [a | {"value": a["value"] + " "} if a["type"] == "AS" else a for a in event["Attribute"]]  # MISP may rewrite values
    r = client.post("/api/articles/a1/share/misp", json={"title": "Reviewed", "items": [domain]}).json()
    (event,) = misp.events.values()
    assert r["updated"] and {a["value"] for a in event["Attribute"]} == {"https://news.example.org/x", "evil.com", "by-hand.example"}
    assert event["distribution"] == "1"
    assert client.get("/api/articles/a1/share").json()["sent"]["event_id"] == event["id"]

    misp.blocked |= set(misp.events)  # deleted in MISP, which then refuses that ID
    misp.events.clear()
    assert client.post("/api/articles/a1/share/misp", json={"title": "Again", "items": [ip]}).json()["updated"] is False


def test_bad_input_sends_nothing(client, misp):
    connect(client)
    for body in ({"title": "x", "items": []}, {"title": " ", "items": [{"kind": "cve", "value": "CVE-2024-3400"}]},
                 {"title": "x", "items": [{"kind": "domain", "value": "not a domain"}]}, {"title": "x", "items": [{"kind": "nope", "value": "x"}]},
                 {"title": "x", "items": "evil.com"}):
        assert client.post("/api/articles/a1/share/misp", json=body).status_code == 400
    assert not misp.requests
    client.put("/api/misp", json={"url": "https://misp.example.org", "key": "b" * 40})
    r = client.post("/api/articles/a1/share/misp", json={"title": "x", "items": [{"kind": "cve", "value": "CVE-2024-3400"}]})
    assert r.status_code == 502 and "refused the API key" in r.json()["detail"]


def test_ignored_values_stay_out(client):
    client.post("/api/share/ignored", json={"kind": "domain", "value": "evil.com"})
    d = client.get("/api/articles/a1/share").json()
    assert d["ignored"] == 1 and "evil.com" not in values(d["items"]) and "https://evil.com/a.zip" in values(d["items"])
    assert client.post("/api/share/ignored", json={"kind": "domain", "value": "evil.com", "ignore": False}).json() == {"items": []}


def test_stix_bundle(client):
    items = [{"kind": "actor", "value": "APT28"}, {"kind": "ransomware", "value": "LockBit"}, {"kind": "cve", "value": "cve-2024-3400"},
             {"kind": "domain", "value": "evil.com", "detect": True}, {"kind": "ipv4", "value": "185.220.101.4"}, {"kind": "sha256", "value": SHA, "detect": True}]
    a, b = (client.post("/api/articles/a1/share/stix", json={"title": "T", "items": items}).json() for _ in range(2))
    assert [o["id"] for o in a["objects"]] == [o["id"] for o in b["objects"]]  # importing twice makes no duplicates
    by_type = {}
    for o in a["objects"]:
        by_type.setdefault(o["type"], []).append(o)
    assert {o["pattern"] for o in by_type["indicator"]} == {"[domain-name:value = 'evil.com']", f"[file:hashes.'SHA-256' = '{SHA}']"}
    assert by_type["ipv4-addr"][0]["value"] == "185.220.101.4" and by_type["vulnerability"][0]["name"] == "CVE-2024-3400"
    report = by_type["report"][0]
    assert set(report["object_refs"]) == {o["id"] for o in a["objects"]} - {report["id"]}
    assert "secret note" not in json.dumps(a)


def test_links_are_never_guessed(client, misp):
    connect(client)
    items = [{"kind": "actor", "value": "Silk Typhoon"}, {"kind": "attack", "value": "T1190"}, {"kind": "attack", "value": "T1059"},
             {"kind": "ransomware", "value": "LockBit"}, {"kind": "malware", "value": "Emotet"}, {"kind": "domain", "value": "evil.com"}, {"kind": "domain", "value": "other.net"}]
    r = client.post("/api/share/enrich", json={"items": items}).json()
    # by MITRE ID even though the names differ; not by a similar name, and not when two entries share it
    assert {i["value"]: i["label"] for i in r["links"]} == {"Silk Typhoon": "HAFNIUM - G0125", "T1190": "Exploit Public-Facing Application - T1190", "LockBit": "LockBit"}
    assert r["warnings"] == [{"value": "evil.com", "lists": ["Known services"]}] and r["lists"] == 1
    misp.lists_on = False
    assert client.post("/api/share/enrich", json={"items": items}).json()["lists"] == 0

    client.post("/api/articles/a1/share/misp", json={"title": "T", "items": items[:3] + [items[3] | {"link": False}]})
    (event,) = misp.events.values()
    assert {t["name"].split('"')[1] for t in event["Tag"]} == {"HAFNIUM - G0125", "Exploit Public-Facing Application - T1190"}
    assert {a["value"] for a in event["Attribute"]} == {"https://news.example.org/x", "T1059", "LockBit"}  # the rest stays text


def test_hints_may_fail_without_blocking(client, misp, monkeypatch):
    connect(client)
    items = [{"kind": "attack", "value": "T1190"}]
    misp_call = misp.__call__

    def broken(request):
        return httpx.Response(500, json={"message": "boom"}) if "galax" in request.url.path or "warning" in request.url.path else misp_call(request)

    monkeypatch.setattr(sharing, "client", lambda verify: httpx.AsyncClient(transport=httpx.MockTransport(broken)))
    assert "boom" in client.post("/api/share/enrich", json={"items": items}).json()["error"]
    r = client.post("/api/articles/a1/share/misp", json={"title": "T", "items": items}).json()
    assert r["links"] == 0 and {a["value"] for a in next(iter(misp.events.values()))["Attribute"]} >= {"T1190"}


def test_tlp_and_tags(client, misp):
    connect(client)
    send = lambda **more: client.post("/api/articles/a1/share/misp", json={"title": "T", "items": [{"kind": "domain", "value": "evil.com"}]} | more)
    names = lambda: {t["name"] for t in next(iter(misp.events.values()))["Tag"]}
    send(tlp="amber", tags=["energy", "energy", " "])
    assert names() == {"tlp:amber", "energy"}
    next(iter(misp.events.values()))["Tag"].append({"name": "by-hand", "id": "ff"})
    send(tlp="green")
    assert names() == {"tlp:green", "by-hand"}  # ours are replaced, theirs stay
    next(iter(misp.events.values()))["Tag"] = [{"name": "tlp:red", "id": "fe"}]
    assert send(tlp="clear").json()["kept_tlp"] == "tlp:red" and names() == {"tlp:red"}
    for bad in ({"tlp": "pink"}, {"tags": ["tlp:clear"]}, {"tags": ["x" * 101]}, {"tags": "a"}):
        assert send(**bad).status_code == 400
    items = [{"kind": "domain", "value": "evil.com"}]
    bundle = client.post("/api/articles/a1/share/stix", json={"title": "T", "tlp": "amber", "tags": ["energy"], "items": items}).json()["objects"]
    marking = next(o for o in bundle if o["type"] == "marking-definition")
    assert marking["name"] == "TLP:AMBER" and all(o["object_marking_refs"] == [marking["id"]] for o in bundle if o is not marking)
    assert bundle[0]["labels"] == ["energy"]


def test_reopening_starts_from_what_was_sent(client, misp):
    connect(client)
    items = [{"kind": "domain", "value": "evil.com", "detect": True}, {"kind": "domain", "value": "added.example.net"}]
    client.post("/api/articles/a1/share/misp", json={"title": "Mine", "tlp": "green", "tags": ["energy"], "items": items})
    d = client.get("/api/articles/a1/share").json()
    assert values(d["items"], on=True) == {"evil.com", "added.example.net"} and values(d["items"], detect=True) == {"evil.com"}
    assert (d["title"], d["tlp"], d["tags"]) == ("Mine", "green", ["energy"])
    assert client.get("/api/articles").json()["items"][0]["in_misp"] is True
