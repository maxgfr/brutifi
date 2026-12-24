"""Keyboard and zoom regressions for the notice and 404 pages.

Run with an installed Chrome: uv run --with playwright python scripts/check-accessibility.py
"""

import re
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

SITE = Path(__file__).resolve().parents[1] / "site"


def local_asset(route):
    url = urlsplit(route.request.url)
    path = (SITE / url.path.lstrip("/")).resolve()
    if url.hostname == "local.test" and path.is_relative_to(SITE) and path.is_file():
        route.fulfill(path=path)
    else:
        route.abort()


def luminance(rgb):
    def linear(channel):
        x = int(channel) / 255
        return x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4

    r, g, b = map(linear, re.findall(r"\d+", rgb))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def check_focus(page, selector, surface, case):
    focused = page.locator(selector + ":focus-visible")
    assert focused.count() == 1, (case, selector)
    ring = focused.evaluate("""e => {
        const style = getComputedStyle(e);
        return parseFloat(style.outlineWidth) > 0 ? style.outlineColor : null;
    }""")
    assert ring, (case, selector, "missing focus ring")
    background = page.locator(surface).evaluate("e => getComputedStyle(e).backgroundColor")
    low, high = sorted(map(luminance, (ring, background)))
    assert (high + 0.05) / (low + 0.05) >= 3, (case, selector, ring, background)


def check_page(browser, name, width, font_size):
    page = browser.new_page(viewport={"width": width, "height": 800}, reduced_motion="reduce")
    page.route("**/*", local_asset)
    page.goto(f"https://local.test/{name}")
    page.add_style_tag(content=f"html {{font-size: {font_size}px}}")
    page.evaluate("document.fonts.ready")
    case = name, width, font_size
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), case
    skip = page.locator(".skip-link")
    assert skip.evaluate("e => e.getBoundingClientRect().bottom <= 0"), case
    page.keyboard.press("Tab")
    check_focus(page, ".skip-link", ".page-head", case)
    assert skip.evaluate("""e => {
        const box = e.getBoundingClientRect();
        return e === document.activeElement && box.top >= 0 && box.right <= innerWidth;
    }"""), case
    page.keyboard.press("Tab")
    check_focus(page, ".crumb a", ".page-head", case)
    page.keyboard.press("Shift+Tab")
    page.keyboard.press("Enter")
    assert page.evaluate("document.activeElement.id === 'main'"), case
    if name == "ethics/index.html":
        links = page.locator("main a")
        checked = 0
        for index in range(links.count()):
            page.keyboard.press("Tab")
            if links.nth(index).evaluate("e => !!e.closest('.callout')"):
                check_focus(page, ".callout a", ".callout", case)
                checked += 1
        assert checked >= 2, case
    page.close()


if __name__ == "__main__":
    with sync_playwright() as pw:
        chrome = pw.chromium.launch(channel="chrome", headless=True)
        for name in ("ethics/index.html", "404.html"):
            for width, font_size in ((320, 16), (320, 32), (390, 20), (1280, 16)):
                check_page(chrome, name, width, font_size)
        chrome.close()
    print("Keyboard and zoom checks passed.")
