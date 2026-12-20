"""Render static/logo.svg to the PNG app icons: uv run --group browser python scripts/render_icons.py"""
from pathlib import Path

from playwright.sync_api import sync_playwright

STATIC = Path(__file__).resolve().parent.parent / "src" / "cti_workbench" / "static"
square = (STATIC / "logo.svg").read_text().replace('rx="8"', 'rx="0"')  # iOS and Android round the corners themselves

with sync_playwright() as p:
    browser = p.chromium.launch()
    page = browser.new_page()
    for size in (180, 192, 512):
        page.set_viewport_size({"width": size, "height": size})
        page.set_content(f'<body style="margin:0">{square.replace("<svg ", f"<svg width={size} height={size} ", 1)}</body>')
        page.screenshot(path=str(STATIC / f"icon-{size}.png"))
    browser.close()
