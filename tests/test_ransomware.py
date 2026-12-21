"""Ransomware victims from the ransomware.live RSS feed, and health checks for non-feed sources."""

import asyncio
import json
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

import httpx

from cti_workbench import fetcher, health, ransomware
from cti_workbench.db import Database

NOW = datetime.now(timezone.utc).replace(microsecond=0)


def item(group: str, victim: str, country: str, hours_ago: float, description: str = "N/A") -> str:
    return (f"<item><title>🏴‍☠️ {group.title()} has just published a new victim : {victim}</title>"
            f"<link>https://www.ransomware.live/id/{victim.replace(' ', '')}</link><description>{description}</description>"
            f"<guid>https://www.ransomware.live/group/{group}?h{hours_ago}</guid><category>{country}</category>"
            f"<pubDate>{format_datetime(NOW - timedelta(hours=hours_ago))}</pubDate></item>")


def feed(*items: str) -> bytes:
    return ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Ransomware.live</title>'
            + "".join(items) + "</channel></rss>").encode()


FIRST = feed(item("qilin", "Acme GmbH", "DE", 5, "Acme makes valves. 40 GB of contracts."),
             item("rhysida", "Beta Corp", "N/A", 3),
             "<item><title>Weekly statistics</title><link>https://www.ransomware.live/</link></item>")


def refresh(db, answer) -> int:
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: answer)) as client:
            return await ransomware.refresh(db, client)
    return asyncio.run(go())


def test_victims_come_from_the_feed(tmp_path):
    db = Database(tmp_path / "r.db")
    assert refresh(db, httpx.Response(200, content=FIRST)) == 2
    rows = {r["victim"]: dict(r) for r in db.query("SELECT * FROM ransom_victims")}
    acme, beta = rows["Acme GmbH"], rows["Beta Corp"]
    assert (acme["grp"], acme["country"], acme["sector"]) == ("qilin", "DE", "")
    assert acme["discovered"] == (NOW - timedelta(hours=5)).isoformat()
    assert acme["url"] == "https://www.ransomware.live/id/AcmeGmbH" and acme["description"].startswith("Acme makes valves")
    assert (beta["grp"], beta["country"], beta["description"]) == ("rhysida", "", "")
    assert all(r["seen"] == "" for r in rows.values())  # the first download is history: no watch alerts
    assert health.sources(db)["ransomware"]["state"] == "ok" and db.get_meta("ransom_fetched")

    later = feed(item("akira", "Gamma AG", "CH", 1), item("qilin", "Acme GmbH", "DE", 5))
    assert refresh(db, httpx.Response(200, content=later)) == 1
    assert db.one("SELECT seen FROM ransom_victims WHERE victim = 'Gamma AG'")["seen"]  # new victims are news


def test_a_dead_source_shows_up_next_to_the_feeds(tmp_path):
    db = Database(tmp_path / "d.db")
    assert refresh(db, httpx.Response(404)) == 0
    src = health.sources(db)["ransomware"]
    assert (src["state"], src["label"], src["detail"]) == ("failing", "Last update failed", "HTTP 404")
    assert not any(p["id"] is None for p in health.attention(db))  # one failure is a blip

    refresh(db, httpx.Response(200, text="<html><body>Maintenance</body></html>"))
    assert health.sources(db)["ransomware"]["detail"] == "ValueError: the feed lists no victims"
    refresh(db, httpx.Response(404))
    stored = json.loads(db.get_meta("source_ransomware"))
    db.set_meta("source_ransomware", json.dumps(stored | {"since": (NOW - timedelta(hours=7)).isoformat()}))
    problem = [p for p in health.attention(db) if p["id"] is None]
    assert [(p["name"], p["state"]) for p in problem] == [("ransomware.live victims", "broken")]
    assert problem[0]["label"].startswith("Failing for 7 hours")

    refresh(db, httpx.Response(200, content=FIRST))
    assert health.sources(db)["ransomware"]["state"] == "ok" and not any(p["id"] is None for p in health.attention(db))


def test_kev_download_failures_are_recorded(tmp_path):
    db = Database(tmp_path / "k.db")

    def kev(answer):
        async def go():
            async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: answer)) as client:
                await fetcher.refresh_kev(db, client, curl=False)
        asyncio.run(go())

    kev(httpx.Response(500))
    assert health.sources(db)["kev"]["detail"] == "HTTP 500" and not db.get_meta("kev_fetched")
    kev(httpx.Response(200, json={"vulnerabilities": []}))
    assert health.sources(db)["kev"]["detail"] == "ValueError: the catalog lists no vulnerabilities"
    kev(httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2026-0001", "vendorProject": "Acme", "product": "Gateway"}]}))
    assert health.sources(db)["kev"]["state"] == "ok" and db.get_meta("kev_count") == "1"


def test_status_lists_the_sources(tmp_path):
    from fastapi.testclient import TestClient

    from cti_workbench.main import create_app

    client = TestClient(create_app(tmp_path / "s.db", background=False))
    sources = {s["key"]: s for s in client.get("/api/status").json()["sources"]}
    assert set(sources) == {"kev", "ransomware"} and sources["ransomware"]["state"] == "pending"


def test_an_older_database_without_source_status_shows_the_last_download(tmp_path):
    db = Database(tmp_path / "old.db")
    assert health.sources(db)["kev"]["state"] == "pending"
    db.set_meta("kev_fetched", "2026-12-21T04:22:26+00:00")  # set by versions before source health
    kev = health.sources(db)["kev"]
    assert kev["state"] == "ok" and kev["last_ok"] == "2026-12-21T04:22:26+00:00"
