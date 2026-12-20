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


def test_import(page):
    page.on("dialog", lambda dialog: dialog.accept())
    page.goto("/")
    for app, message in [("bad", "Import failed"), ("turmfalke", "Imported")]:
        page.locator("#import-file").set_input_files({
            "name": "config.json", "mimeType": "application/json", "buffer": json.dumps({"app": app}).encode()
        })
        expect(page.locator("#import-result")).to_contain_text(message)


@pytest.mark.parametrize("width", [390, 1280])
def test_entity_edit(page, width):
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.set_viewport_size({"width": width, "height": 844})
    page.goto("/")
    page.locator('[data-tab="trends"]').click()
    search = page.locator("#tr-search")
    # an unknown name can be added from the search
    search.fill("Frost Finch")
    search.press("Enter")
    page.get_by_role("button", name="Add it", exact=True).click()
    expect(page.locator("#modal-title")).to_have_text("Add an actor, malware or product")
    form = page.locator(".catalog-form")
    expect(form.locator("input").first).to_have_value("Frost Finch")
    form.locator("textarea").first.fill("Finch Group")
    page.get_by_role("button", name="Save", exact=True).click()
    expect(page.locator("#entity-panel h1")).to_have_text("Frost Finch")
    # a known one: Edit in its profile, preview, save, restore
    search.fill("APT28")
    search.press("Enter")
    expect(page.locator("#entity-panel h1")).to_have_text("APT28")
    expect(page.locator("#entity-panel").get_by_text("Watch victims")).to_have_count(0)
    page.locator("#entity-panel").get_by_role("button", name="Edit", exact=True).click()
    expect(page.locator("#modal-title")).to_have_text("Edit APT28")
    aliases = page.locator(".catalog-form textarea").first
    aliases.fill(aliases.input_value() + "\nTest alias 123")
    page.get_by_role("button", name="Preview matches", exact=True).click()
    expect(page.locator(".catalog-form")).to_contain_text("matches in 30 days")
    page.get_by_role("button", name="Save", exact=True).click()
    expect(page.locator("#entity-panel .aliases")).to_contain_text("Test alias 123")
    page.on("dialog", lambda dialog: dialog.accept())
    page.locator("#entity-panel").get_by_role("button", name="Edit", exact=True).click()
    expect(page.locator("#modal-title")).to_have_text("Edit APT28")
    page.get_by_role("button", name="Restore defaults", exact=True).click()
    expect(page.locator("#entity-panel .aliases")).not_to_contain_text("Test alias 123")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert not errors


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
            for tab, selector in (("trends","#tr-mentions .trend-bar"),("watches",".w-head"),("news",".toolbar")):
                page.locator(f'[data-tab="{tab}"]').click()
                expect(page.locator(selector).first).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.locator('[data-tab="settings"]').click()
    page.locator('button[data-sec="data"]').click()
    expect(page.locator("#stats")).to_contain_text("Feed health")
    assert not errors


def test_inbox(page, tmp_path):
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


def test_watch_templates_and_briefing(page):
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto("/")
    page.locator('[data-tab="watches"]').first.click()
    for name in ("Regional ransomware", "Supplier on a leak site", "Exploited vulnerabilities"):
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
    page.locator(".w-intro").evaluate("el => el.open = true")
    expect(page.locator(".w-intro")).to_contain_text("use keyword lists")
