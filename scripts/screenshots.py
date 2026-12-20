"""Record the README screenshots and docs/screenshots/demo.gif from a fresh demo instance.

    uv run --group browser python scripts/screenshots.py

Starts Turmfalke on a temporary database, fetches the real public feeds (about 30 seconds),
adds four example watches with a seven-day backfill, then drives Chromium through the app.
Needs network access and ffmpeg. Your own database is never touched.
"""
import json
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "screenshots"
PORT = 8799
BASE = f"http://127.0.0.1:{PORT}"
WATCHES = [
    ("Exploited vulnerabilities", "kev", {"terms": ["Microsoft", "Fortinet", "Ivanti", "Cisco", "Citrix"]}),
    ("VPN zero-days", "query", {"q": '(FortiGate OR Fortinet OR Ivanti OR NetScaler OR "Palo Alto") AND (zero-day OR exploited OR vulnerability)'}),
    ("Identity attacks", "query", {"q": '("Entra ID" OR Okta OR Microsoft OR OAuth) AND (phishing OR "token theft" OR MFA)'}),
    ("Ransomware in DACH", "query", {"q": "ransomware AND (Germany OR German OR Austria OR Switzerland OR Swiss)"}),
]


def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "X-CTIWB": "1"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def wait_for_first_refresh(timeout=240):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            status = call("GET", "/api/status")
            if status.get("last_refresh") and not status.get("refreshing"):
                return status
        except OSError:
            pass
        time.sleep(2)
    sys.exit("the demo instance did not finish its first refresh")


class Recorder:
    """Screenshots for the README, plus timed frames for the GIF."""

    def __init__(self, work: Path):
        self.dir = work / "frames"
        self.dir.mkdir(parents=True)
        self.frames: list[tuple[Path, float]] = []

    def frame(self, page, hold):
        path = self.dir / f"{len(self.frames):03d}.png"
        page.screenshot(path=str(path))
        self.frames.append((path, hold))

    def gif(self, target: Path, work: Path):
        listing = work / "frames.txt"
        lines = [line for path, hold in self.frames for line in (f"file '{path}'", f"duration {hold}")]
        listing.write_text("\n".join(lines + [f"file '{self.frames[-1][0]}'"]) + "\n")
        scale = "fps=12,scale=960:-1:flags=lanczos"
        source = ["-f", "concat", "-safe", "0", "-i", str(listing)]
        palette = work / "palette.png"
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *source,
                        "-vf", f"{scale},palettegen=max_colors=160:stats_mode=diff", str(palette)], check=True)
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *source, "-i", str(palette),
                        "-lavfi", f"{scale}[x];[x][1:v]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle", str(target)], check=True)


def settle(page, ms=900):
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(ms)


LOOKUP_SAMPLE = """Phishing kit hosted on login-micros0ft[.]com, payload from hxxps://cdn-update[.]net/a.zip
C2 185.220.101[.]4:443, SHA256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
Exploits CVE-2024-3400 (T1190)"""


def tour(browser, rec: Recorder):
    page = browser.new_context(viewport={"width": 1440, "height": 860}, color_scheme="dark").new_page()
    page.goto(BASE)
    settle(page, 1500)
    rec.frame(page, 2.0)
    for _ in range(3):  # walk the priority list
        page.keyboard.press("j")
        page.wait_for_timeout(500)
        rec.frame(page, 1.0)
    page.screenshot(path=str(OUT / "news.png"))
    page.locator("#views").get_by_text("CISA KEV").click()  # only stories with exploited CVEs
    settle(page)
    page.keyboard.press("j")
    page.wait_for_timeout(600)
    rec.frame(page, 2.2)

    page.keyboard.press("l")  # indicator lookup with defanged values
    lookup = page.locator(".lookup textarea")
    lookup.fill(LOOKUP_SAMPLE)
    rec.frame(page, 1.2)
    page.get_by_role("button", name="Look up", exact=True).click()
    settle(page, 500)
    rec.frame(page, 2.6)
    page.keyboard.press("Escape")

    page.click('[data-tab="trends"]')
    settle(page, 1500)
    page.screenshot(path=str(OUT / "trends.png"))
    rec.frame(page, 2.4)
    page.locator(".tlist li").first.click()  # actor profile
    settle(page, 1200)
    rec.frame(page, 2.6)
    page.get_by_role("button", name="Back").first.click()
    page.wait_for_timeout(400)
    page.get_by_role("button", name="Ransomware victims").first.click()
    settle(page, 1200)
    rec.frame(page, 2.4)

    page.click('[data-tab="watches"]')
    settle(page, 1200)
    page.screenshot(path=str(OUT / "watches-inbox.png"))
    rec.frame(page, 2.6)
    page.get_by_text("Watch templates").click()
    page.get_by_role("button", name="VPN zero-days").click()
    settle(page)
    rec.frame(page, 1.8)
    page.get_by_role("button", name="Test on the last 30 days").click()
    settle(page, 1500)
    page.screenshot(path=str(OUT / "watch-editor.png"))
    rec.frame(page, 2.6)
    page.keyboard.press("Escape")

    page.click("#btn-settings")
    page.click('#admin-nav [data-sec="catalog"]')
    settle(page, 1500)
    page.screenshot(path=str(OUT / "catalog.png"))
    rec.frame(page, 1.6)
    search = page.get_by_placeholder("Search names or aliases")
    for i, ch in enumerate("microsoft"):
        search.type(ch)
        page.wait_for_timeout(120)
        if i % 2 or i == 8:
            rec.frame(page, 0.25)
    settle(page, 600)
    rec.frame(page, 2.2)

    page.click('#admin-nav [data-sec="keywords"]')
    settle(page)
    rec.frame(page, 2.2)
    page.click('#admin-nav [data-sec="feeds"]')
    settle(page)
    page.screenshot(path=str(OUT / "settings.png"))
    rec.frame(page, 2.4)

    page.click('[data-tab="news"]')  # and the light theme
    settle(page)
    page.keyboard.press("t")
    page.keyboard.press("j")
    page.wait_for_timeout(700)
    rec.frame(page, 2.4)


def phone(browser):
    page = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, color_scheme="dark",
                               is_mobile=True, has_touch=True).new_page()
    page.goto(BASE)
    settle(page, 1200)
    page.click('[data-tab="watches"]')
    settle(page, 1200)
    page.screenshot(path=str(OUT / "phone-alerts.png"))


def main():
    work = Path(tempfile.mkdtemp(prefix="turmfalke-shots-"))
    server = subprocess.Popen([shutil.which("turmfalke") or "turmfalke", "--port", str(PORT), "--no-browser",
                               "--db", str(work / "demo.db")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        status = wait_for_first_refresh()
        print(f"{status['articles']} articles fetched")
        for name, kind, spec in WATCHES:
            watch = call("POST", "/api/watches", {"name": name, "kind": kind, "spec": spec})
            call("POST", f"/api/watches/{watch['id']}/backfill", {"days": 7})
        rec = Recorder(work)
        with sync_playwright() as p:
            browser = p.chromium.launch()
            tour(browser, rec)
            phone(browser)
            browser.close()
        rec.gif(OUT / "demo.gif", work)
        print(f"{len(rec.frames)} frames, {sum(h for _, h in rec.frames):.1f}s, "
              f"{(OUT / 'demo.gif').stat().st_size // 1024} KB GIF")
    finally:
        server.terminate()
        server.wait(10)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
