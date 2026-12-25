import json
import socket
import os
import threading
import time

import pytest
import uvicorn
from playwright.sync_api import expect, sync_playwright

from cti_workbench.main import create_app


@pytest.fixture
def page(tmp_path):
    with socket.socket() as sock, sync_playwright() as pw:
        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(create_app(tmp_path / "test.db", background=False), log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(.05)
            assert server.started
            browser = getattr(pw, os.getenv("TURMFALKE_BROWSER","chromium")).launch()
            tab = browser.new_page(base_url=f"http://127.0.0.1:{sock.getsockname()[1]}")
            tab.set_default_timeout(4000)
            tab.on("pageerror", lambda e: print(e))
            yield tab
            browser.close()
        finally:
            server.should_exit = True
            thread.join(5)


@pytest.mark.parametrize("width", [390, 1280])
def test_editor(page, width):
    page.set_viewport_size({"width": width, "height": 844})
    page.goto("/")
    page.locator('[data-tab="watches"]').first.click()

    def button(name):
        return page.get_by_role("button", name=name, exact=True)

    def word(value):
        field = page.locator(".qb-input").last
        field.fill(value)
        field.press("Enter")

    button("+ New watch").click()
    word("alpha")
    button("OR condition").click()
    word("beta")
    button("AND condition").click()
    word("delta")
    button("OR group").click()
    word("gamma")
    button("Exclude").click()
    word("webinar")
    expect(page.locator(".qb-stat")).to_be_visible()
    assert page.locator(".w-editor").evaluate("el => el.scrollWidth <= el.clientWidth + 1")
    button("Create watch").click()
    button("Edit").click()
    expect(page.locator(".qb-chip")).to_have_count(5)
    button("Remove group").last.click()
    page.locator(".qb-del").first.click()
    for _ in range(6):
        button("AND condition").click()
    expect(button("OR group")).to_be_disabled()
    button("Text search").click()
    expect(page.locator(".qb-stat")).to_have_count(0)


def test_import(page):
    page.on("dialog", lambda dialog: dialog.accept())
    page.goto("/")
    for app, message in [("bad", "Import failed"), ("turmfalke", "Imported")]:
        page.locator("#import-file").set_input_files({
            "name": "config.json", "mimeType": "application/json", "buffer": json.dumps({"app": app}).encode()
        })
        expect(page.locator("#import-result")).to_contain_text(message)


def test_delayed_preview(page):
    pending = []
    page.route("**/api/watches/preview", lambda route: pending.append(route))
    page.goto("/")
    page.locator('[data-tab="watches"]').first.click()
    page.get_by_text("+ New watch", exact=True).click()
    for index, word in enumerate(("alpha", "beta", "gamma")):
        with page.expect_request("**/api/watches/preview"):
            field = page.locator(".qb-input")
            field.fill(word)
            field.press("Enter")
        for _ in range(100):
            if len(pending) > index:
                break
            page.wait_for_timeout(10)
        if word == "beta":
            pending[1].fulfill(json={"count": 2, "days": 30, "per_day": [2], "sources": 1, "items": []})
            expect(page.locator(".qb-stat")).to_contain_text("2 stories")
            pending[0].fulfill(json={"count": 9, "days": 30, "per_day": [9], "sources": 1, "items": []})
            page.wait_for_load_state("networkidle")
            expect(page.locator(".qb-stat")).to_contain_text("2 stories")
    page.get_by_role("button", name="Text search", exact=True).click()
    pending[2].fulfill(json={"count": 7, "days": 30, "per_day": [7], "sources": 1, "items": []})
    page.wait_for_load_state("networkidle")
    expect(page.locator(".qb-stat")).to_have_count(0)


@pytest.mark.parametrize("width", [390, 1280])
def test_catalog(page, width):
    page.set_viewport_size({"width": width, "height": 844})
    page.goto("/")
    page.keyboard.press("4")  # the Catalog lives in Settings
    row = page.locator(".cat-item").first
    expect(row).to_have_css("display", "grid")
    expect(page.locator(".catalog-results")).to_have_css("overflow-y", "auto")
    expect(page.locator('#admin-nav [data-sec="catalog"]')).to_have_class("active")
    if width > 700:
        assert row.bounding_box()["x"] > 20
    page.get_by_text("+ Add entity", exact=True).click()
    page.locator(".catalog-form input").first.fill("Test group")
    page.locator(".catalog-form textarea").nth(0).fill("Alias123")
    page.locator(".catalog-form textarea").nth(2).fill("Priority")
    page.get_by_text("Save entity", exact=True).click()
    page.get_by_placeholder("Search names or aliases").fill("Alias123")
    expect(page.locator(".cat-item")).to_have_count(1)
    expect(page.locator(".cat-item")).to_contain_text("Test group")
    assert page.locator("#tab-catalog").evaluate("el => el.scrollWidth <= el.clientWidth + 1")
    page.locator('[data-tab="watches"]').click()
    page.get_by_text("+ New watch", exact=True).click()
    page.locator(".qb-input").click()
    page.get_by_text("Collection · Priority", exact=True).click()
    expect(page.locator(".qb-stat")).to_be_visible()


def test_catalog_actions(page):
    page.goto("/")
    page.keyboard.press("4")  # the Catalog lives in Settings
    def click(name):
        page.get_by_role("button", name=name, exact=True).click()

    page.get_by_label("Select APT28", exact=True).check()
    page.get_by_label("Select Akira", exact=True).check()
    click("+ Collection")
    page.get_by_placeholder("Collection name").fill("Focus")
    click("Apply")
    page.get_by_role("button", name="Filters", exact=True).click()
    page.locator(".cat-choice").filter(has_text="Focus").click()
    expect(page.locator(".cat-item")).to_have_count(2)
    click("Rename")
    page.get_by_placeholder("Collection name").fill("Important")
    click("Apply")
    expect(page.locator(".cat-main h2")).to_have_text("Important")
    click("APT28")
    click("Edit")
    click("Preview matches")
    expect(page.locator(".catalog-form")).to_contain_text("matches in 30 days")
    page.keyboard.press("Escape")
    page.keyboard.press("Escape")
    page.get_by_label("Select all filtered entities").check()
    click("Watch selected")
    expect(page.locator(".qb-chip")).to_have_count(2)


def test_notes_and_layout(page, tmp_path):
    import sqlite3
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(tmp_path / "test.db") as db:
        for i in ("one", "two"):
            db.execute("INSERT INTO articles(id,title,link,published,fetched,feed_id) SELECT ?,?,?,?, ?,id FROM feeds WHERE enabled LIMIT 1",
                       (i, i, "https://example.org/"+i, now, now))
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto("/")
    rows = page.locator("li.art")
    expect(rows).to_have_count(2)
    note = page.locator("textarea.note")
    rows.first.click()
    note.fill("first draft")
    rows.last.click()
    note.fill("second draft")
    expect(page.get_by_text("Saved",exact=True)).to_be_visible()
    page.reload()
    rows.first.click()
    expect(note).to_have_value("first draft")
    rows.last.click()
    expect(note).to_have_value("second draft")
    page.route("**/api/articles/*", lambda route: route.abort())
    note.fill("recover me")
    retry = page.get_by_role("button", name="Retry",exact=True)
    expect(retry).to_be_visible()
    page.unroute("**/api/articles/*")
    retry.click()
    expect(page.get_by_text("Saved",exact=True)).to_be_visible()
    page.reload()
    rows.last.click()
    expect(note).to_have_value("recover me")
    for width in (390,1280):
        page.set_viewport_size({"width":width,"height":844})
        for theme in ("light","dark"):
            page.evaluate("theme=>document.documentElement.dataset.theme=theme",theme)
            for tab, selector in (("trends","#tr-mentions .trend-bar"),("watches",".w-head"),("catalog",".cat-item"),("news",".toolbar")):
                if tab == "catalog":
                    page.locator('[data-tab="settings"]').first.click()
                    page.locator('#admin-nav [data-sec="catalog"]').click()
                else:
                    page.locator(f'[data-tab="{tab}"]').first.click()
                expect(page.locator(selector).first).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.locator('[data-tab="settings"]').click()
    page.locator('button[data-sec="data"]').click()
    expect(page.locator("#stats")).to_contain_text("Feed health")
    assert not errors


def test_inbox_and_catalog_undo(page, tmp_path):
    import sqlite3

    with sqlite3.connect(tmp_path / "test.db") as db:
        db.execute("""INSERT INTO watches(name,kind,spec,created,checked)
            VALUES('Victims','ransom','{"groups":["qilin"]}','2026-01-01','2026-01-01')""")
        db.executemany("INSERT INTO alerts(watch_id,ref,title,happened,created) VALUES(1,?,?,'2026-01-01','2026-01-01')",
                       [(str(i),f"Alert {i}") for i in range(203)])
    page.goto("/")
    page.locator('[data-tab="watches"]').click()
    def click(label):
        page.get_by_role("button", name=label, exact=True).click()

    page.locator(".w-list li").last.click()
    expect(page.locator("#w-inbox h1")).to_have_text("Victims")
    for count in (100,200):
        expect(page.locator(".w-alerts > li")).to_have_count(count)
        click("Load more")
    expect(page.locator(".w-alerts > li")).to_have_count(203)
    click("Mute 24h")
    click("Unmute")
    click("Duplicate watch")
    expect(page.get_by_placeholder("akira, qilin")).to_have_value("qilin")
    click("Create watch")
    expect(page.locator(".w-list li")).to_have_count(3)
    page.keyboard.press("4")  # the Catalog lives in Settings
    page.get_by_label("Select APT28",exact=True).check()
    click("+ Tag")
    page.get_by_placeholder("Tag name").fill("Temporary")
    click("Apply")
    click("Undo")
    expect(page.get_by_label("Filter by tag")).to_be_hidden()


def test_watch_templates_and_briefing(page):
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto("/")
    page.locator('[data-tab="watches"]').first.click()
    for name in ("VPN zero-days", "Regional ransomware", "Identity attacks", "Exploited vulnerabilities"):
        page.locator(".w-intro").evaluate("el => el.open = true")
        page.get_by_role("button", name=name, exact=True).click()
        with page.expect_response("**/api/watches/preview") as preview:
            page.get_by_text("Test on the last 30 days", exact=True).click()
        assert preview.value.ok
        page.get_by_text("Create watch", exact=True).click()
        expect(page.locator(".w-head h1")).to_have_text(name)
    page.get_by_text("Last 24 hours", exact=True).click()
    expect(page.locator(".w-brief")).to_contain_text("0 KEV additions")
    expect(page.locator("#w-inbox").get_by_text("Mark all read", exact=True)).to_have_count(0)
    page.locator("#w-inbox").get_by_text("Clear filters", exact=True).click()
    expect(page.locator(".w-brief")).to_have_count(0)


def test_news_choices_survive_a_reload(page):
    """The Unread switch, sort and time window stay as chosen after a reload; the start settings
    only apply to a browser that has no saved choices yet."""
    page.goto("/")
    page.wait_for_load_state("networkidle")  # start-up has applied the saved choices
    expect(page.locator("#unread")).not_to_be_checked()
    page.keyboard.press("u")
    page.keyboard.press("n")
    page.locator("#days button", has_text="7d").click()
    expect(page.locator("#unread")).to_be_checked()
    page.reload()
    page.wait_for_load_state("networkidle")
    expect(page.locator("#unread")).to_be_checked()
    expect(page.locator("#sort button.active")).to_have_text("Newest")
    expect(page.locator("#days button.active")).to_have_text("7d")

    page.request.patch("/api/settings", headers={"X-CTIWB": "1"}, data={"start_unread": False, "start_sort": "priority"})
    page.reload()
    page.wait_for_load_state("networkidle")
    expect(page.locator("#unread")).to_be_checked()  # the remembered choice wins over the setting

    page.evaluate("localStorage.removeItem('ctiwb-prefs')")  # a browser seeing Turmfalke for the first time
    page.reload()
    page.wait_for_load_state("networkidle")
    expect(page.locator("#unread")).not_to_be_checked()
    expect(page.locator("#sort button.active")).to_have_text("Priority")


def test_unread_counts_follow_reading(page, tmp_path):
    """Opening a story updates the tiles, sidebar and tab at once, folded duplicates included,
    and the numbers equal what the server reports after a reload."""
    import sqlite3
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(tmp_path / "test.db") as db:
        feeds = [r[0] for r in db.execute("SELECT id FROM feeds WHERE enabled LIMIT 2")]
        same = "Critical ransomware campaign exploits hospital backup servers"
        for i, title, feed in (("a", same, feeds[0]), ("b", same, feeds[1]), ("c", "Quarterly newsletter", feeds[0])):
            db.execute("INSERT INTO articles(id,title,link,published,fetched,feed_id) VALUES (?,?,?,?,?,?)",
                       (i, title, "https://example.org/" + i, now, now, feed))
    page.goto("/")
    page.wait_for_load_state("networkidle")
    tile = page.locator("#kpis .kpi").first.locator(".k-val")
    expect(tile).to_have_text("3")
    loads = []
    page.on("request", lambda r: loads.append(r.url) if "/api/articles?" in r.url else None)
    with page.expect_response("**/api/articles/mark-read"):
        page.locator("li.art", has_text="ransomware").click()
    expect(tile).to_have_text("1")
    expect(page.locator("#tab-unread")).to_have_text("1")
    assert not loads  # updated in place, not by a reload

    def numbers():
        return [page.locator(s).all_inner_texts() for s in ("#kpis", "#views", "#lists", "#source")]

    before = numbers()
    page.reload()
    page.wait_for_load_state("networkidle")
    expect(tile).to_have_text("1")
    assert numbers() == before

    page.locator("li.art", has_text="ransomware").click()
    page.keyboard.press("m")
    expect(tile).to_have_text("2")


def _add_stories(path, *ids):
    import sqlite3
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(path) as db:
        for i in ids:
            db.execute("INSERT INTO articles(id,title,link,published,fetched,feed_id) SELECT ?,?,?,?,?,id FROM feeds WHERE enabled ORDER BY id LIMIT 1",
                       (i, i, "https://example.org/" + i, now, now))


def test_counts_follow_stars_notes_and_mark_all(page, tmp_path):
    _add_stories(tmp_path / "test.db", "one", "two")
    page.goto("/")
    page.wait_for_load_state("networkidle")

    def count(label):
        return page.locator("#views li", has_text=label).locator(".count")

    page.locator("li.art").first.locator(".star").click()
    expect(count("Starred")).to_have_text("1")
    page.locator("li.art").first.click()
    page.locator("textarea.note").fill("remember")
    expect(count("My notes")).to_have_text("1")
    page.locator("textarea.note").fill("")
    expect(count("My notes")).to_have_text("")

    expect(page.locator("#source")).to_contain_text("·  1")
    page.locator("#btn-markall").click()
    expect(page.locator("#source")).not_to_contain_text("·")
    page.get_by_text("Undo", exact=True).click()
    expect(page.locator("#source")).to_contain_text("·  1")


def test_failed_save_is_undone(page, tmp_path):
    _add_stories(tmp_path / "test.db", "one")
    page.goto("/")
    page.wait_for_load_state("networkidle")
    page.route("**/api/articles/**", lambda route: route.abort())
    page.locator("li.art").click()
    expect(page.get_by_text("Couldn't mark as read")).to_be_visible()
    expect(page.locator("#tab-unread")).to_have_text("1")
    expect(page.locator("li.art.read")).to_have_count(0)
    page.locator("li.art .star").click()
    expect(page.get_by_text("Couldn't save the star")).to_be_visible()
    expect(page.locator("li.art .star.on")).to_have_count(0)


def test_story_read_in_trends_updates_news(page, tmp_path):
    _add_stories(tmp_path / "test.db", "LockBit hits a hospital")
    page.context.route("https://example.org/**", lambda route: route.fulfill(body="ok"))
    page.goto("/")
    page.wait_for_load_state("networkidle")
    expect(page.locator("#tab-unread")).to_have_text("1")
    page.locator('[data-tab="trends"]').first.click()
    page.locator("#tr-mentions").get_by_text("LockBit", exact=True).first.click()
    page.get_by_role("link", name="LockBit hits a hospital").first.click()
    expect(page.locator("#tab-unread")).to_have_text("")


def test_new_stories_appear_after_typing(page, tmp_path):
    fetched = ["2026-01-01T00:00:00+00:00"]

    def status(route):
        response = route.fetch()
        route.fulfill(response=response, json={**response.json(), "last_refresh": fetched[0], "refreshing": False})

    page.route("**/api/status*", status)
    page.clock.install()
    _add_stories(tmp_path / "test.db", "one")
    page.goto("/")
    page.wait_for_load_state("networkidle")
    expect(page.locator("li.art")).to_have_count(1)
    _add_stories(tmp_path / "test.db", "two")
    fetched[0] = "2026-01-01T01:00:00+00:00"
    page.locator("#search").focus()
    with page.expect_response("**/api/status*"):
        page.clock.run_for(61_000)
    page.wait_for_load_state("networkidle")
    expect(page.locator("li.art")).to_have_count(1)  # not while the cursor is in a field
    page.locator("#search").blur()
    page.clock.run_for(61_000)
    expect(page.locator("li.art")).to_have_count(2)


def test_read_stories_of_a_cve_are_shown(page, tmp_path):
    _add_stories(tmp_path / "test.db", "Patch now: CVE-2026-12345 exploited")
    page.route("**/api/status*", lambda route: route.fulfill(
        json={**route.fetch().json(), "last_refresh": "2026-01-01T00:00:00+00:00", "refreshing": False}))
    page.goto("/")
    page.wait_for_load_state("networkidle")
    with page.expect_response("**/api/articles/mark-read"):
        page.locator("li.art").click()
    page.keyboard.press("u")
    expect(page.locator("li.art")).to_have_count(0)
    page.locator('[data-tab="trends"]').first.click()
    page.locator("#tr-mentions").get_by_text("CVE-2026-12345").first.click()
    expect(page.locator("li.art")).to_have_count(1)
    expect(page.locator("#unread")).not_to_be_checked()

    page.keyboard.press("u")
    page.get_by_role("button", name="Show read stories").click()
    expect(page.locator("li.art")).to_have_count(1)


def test_starred_and_noted_stories_stay_visible(page, tmp_path):
    import sqlite3
    from datetime import datetime, timedelta, timezone

    page.set_viewport_size({"width": 1440, "height": 860})  # wide enough for the sidebar
    _add_stories(tmp_path / "test.db", "new", "kept", "noted")
    old = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat()
    with sqlite3.connect(tmp_path / "test.db") as db:
        db.execute("UPDATE articles SET published=?, starred=1 WHERE id='kept'", (old,))
        db.execute("UPDATE articles SET published=?, read=1, note='x' WHERE id='noted'", (old,))
    page.goto("/")
    page.wait_for_load_state("networkidle")
    page.locator("#days button", has_text="24h").click()
    page.keyboard.press("u")
    views = page.locator("#views li")
    expect(views.filter(has_text="Starred").locator(".count")).to_have_text("1")
    views.filter(has_text="My notes").click()
    expect(page.locator("li.art")).to_contain_text(["noted"])
    views.filter(has_text="Starred").click()
    expect(page.locator("li.art")).to_contain_text(["kept"])
    expect(page.locator("#tab-unread")).to_have_text("1")  # the other counts keep the 24h window
    page.locator("li.art").click()
    expect(page.locator("li.art.read")).to_have_count(1)
    expect(page.locator("#tab-unread")).to_have_text("1")
    page.reload()
    expect(page.locator("li.art")).to_contain_text(["kept"])


@pytest.mark.parametrize("width", [390, 1280])
def test_review_and_share(page, tmp_path, width):
    import sqlite3

    page.set_viewport_size({"width": width, "height": 844})
    _add_stories(tmp_path / "test.db", "LockBit hits a hospital")
    with sqlite3.connect(tmp_path / "test.db") as db:
        db.execute("UPDATE articles SET content='C2 evil[.]com and cdn[.]harmless[.]net, CVE-2024-3400'")
    sent = []

    def fake_send(route):
        sent.append(route.request.post_data_json)
        route.fulfill(json={"event_id": "7", "link": "https://misp.example.org/events/view/7", "updated": False, "attributes": 3, "rejected": [], "was_published": False})

    page.route("**/share/misp", fake_send)
    page.route("**/api/share/enrich", lambda route: route.fulfill(json={
        "links": [{"kind": "ransomware", "value": "LockBit", "label": "LockBit"}], "warnings": [{"value": "cdn.harmless.net", "lists": ["Known services"]}], "lists": 3, "error": None}))
    page.goto("/")
    page.wait_for_load_state("networkidle")
    page.request.put("/api/misp", headers={"X-CTIWB": "1"}, data={"url": "https://misp.example.org", "key": "a" * 40})
    page.locator("li.art").click()
    page.get_by_role("button", name="Review & share").click()
    row = lambda value: page.locator(".share-row").filter(has=page.get_by_role("checkbox", name=f"Include {value}", exact=True))
    expect(row("evil.com")).to_be_visible()
    expect(row("cdn.harmless.net")).to_contain_text("Known services")
    expect(row("cdn.harmless.net").get_by_role("checkbox", name="Include")).to_be_checked()  # only a hint
    row("LockBit").get_by_label("Link: LockBit").uncheck()
    page.get_by_label("TLP").select_option("amber")
    page.get_by_label("Tags").fill("energy, hospital")
    row("cdn.harmless.net").get_by_role("checkbox", name="Include").uncheck()
    row("evil.com").get_by_label("Detection").check()
    page.get_by_label("Add an indicator").fill("185.220.101[.]4")
    page.get_by_role("button", name="Add", exact=True).click()
    expect(row("185.220.101.4")).to_be_visible()
    assert not sent
    assert page.locator(".modal-box").evaluate("el => el.scrollWidth <= el.clientWidth + 1")
    page.get_by_role("button", name="Send to MISP").click()
    expect(page.locator(".share-foot")).to_contain_text("unpublished draft")
    (body,) = sent
    assert body["tlp"] == "amber" and body["tags"] == ["energy", "hospital"]
    assert not next(i for i in body["items"] if i["value"] == "LockBit")["link"]
    expect(page.locator("li.art")).to_contain_text("In MISP")
    assert {(i["value"], i["detect"]) for i in body["items"]} == {("LockBit", False), ("CVE-2024-3400", False), ("evil.com", True), ("185.220.101.4", False)}
    with page.expect_download() as download:
        page.get_by_role("button", name="Download STIX").click()
    assert json.loads(download.value.path().read_text())["type"] == "bundle"

    row("cdn.harmless.net").get_by_role("button", name="Ignore").click()
    expect(row("cdn.harmless.net")).to_have_count(0)
    page.locator("#modal-close").click()
    page.keyboard.press(",")  # on phones the open story covers the settings button
    page.locator('#admin-nav [data-sec="sharing"]').click()
    expect(page.locator("#sharing-body")).to_contain_text("cdn.harmless.net")
    expect(page.get_by_label("MISP API key")).to_have_value("")
