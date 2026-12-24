#!/usr/bin/env python3
"""Static validation for the BrutiFi presentation site.

Standard library only (Python 3.9+). Validates local page/asset links and
anchors, required metadata and canonicals, sitemap entries, local-only runtime
assets, a single H1 per page, image alt text, and banned unsupported claims.

Run from anywhere:  python3 scripts/check-site.py
Exits non-zero with a clear message on the first category that fails.
"""

from __future__ import annotations

import sys
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urldefrag, urlparse
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent.parent
SITE = REPO_ROOT / "site"

CANONICAL_BASE = "https://brutifi.maxgfr.fr"

# page file -> expected exact canonical (None = only require it starts with base)
PAGES = {
    "index.html": f"{CANONICAL_BASE}/",
    "ethics/index.html": f"{CANONICAL_BASE}/ethics/",
    "404.html": None,
}

# Runtime assets must be local (root-relative). Anchors (<a>) may be external.
RUNTIME_ASSET_RELS = {"stylesheet", "preload", "icon", "modulepreload", "prefetch"}

BANNED_CLAIMS = [
    "unbreakable",
    "maximum security",
    "100% secure",
    "uncrackable",
    "guaranteed security",
    "bulletproof",
    "completely secure",
]


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_attrs: dict = {}
        self.metas: list = []  # list of dicts of attrs
        self.links: list = []  # <link> attr dicts
        self.title = None
        self._in_title = False
        self.h1_count = 0
        self.ids = set()
        self.anchors = []  # (tag, href/src)
        self.scripts = []  # src values
        self.imgs = []  # attr dicts
        self.text_parts = []

    def _attrs(self, attrs):
        return {k.lower(): (v if v is not None else "") for k, v in attrs}

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_starttag(self, tag, attrs):
        a = self._attrs(attrs)
        if tag == "html":
            self.html_attrs = a
        elif tag == "meta":
            self.metas.append(a)
        elif tag == "link":
            self.links.append(a)
        elif tag == "title":
            self._in_title = True
        elif tag == "h1":
            self.h1_count += 1
        elif tag == "a":
            if "href" in a:
                self.anchors.append(a["href"])
        elif tag == "script":
            if "src" in a:
                self.scripts.append(a["src"])
        elif tag == "img":
            self.imgs.append(a)
        if "id" in a and a["id"]:
            self.ids.add(a["id"])

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title = (self.title or "") + data
        self.text_parts.append(data)


def is_external(url: str) -> bool:
    return url.startswith(("http://", "https://", "//"))


def meta_content(metas, *, name=None, prop=None):
    for m in metas:
        if name is not None and m.get("name", "").lower() == name.lower():
            return m.get("content", "")
        if prop is not None and m.get("property", "").lower() == prop.lower():
            return m.get("content", "")
    return None


def resolve_local(page_rel: Path, url: str) -> Path:
    """Resolve a root-relative or page-relative URL to a file inside SITE."""
    path = urldefrag(url)[0]
    if path.startswith("/"):
        target = SITE / path.lstrip("/")
    else:
        target = (SITE / page_rel.parent / path).resolve()
    if path.endswith("/") or target.is_dir():
        target = target / "index.html"
    return target


def check_pages(errors):
    titles, descriptions = {}, {}
    parsed = {}

    for rel, expected_canon in PAGES.items():
        fpath = SITE / rel
        if not fpath.is_file():
            errors.append(f"[{rel}] missing page file")
            continue
        p = PageParser()
        p.feed(fpath.read_text(encoding="utf-8"))
        parsed[rel] = p
        raw = fpath.read_text(encoding="utf-8")

        # lang
        if p.html_attrs.get("lang", "").lower() != "en":
            errors.append(f'[{rel}] <html> must have lang="en"')

        # viewport
        if not meta_content(p.metas, name="viewport"):
            errors.append(f"[{rel}] missing responsive viewport meta")

        # title
        title = (p.title or "").strip()
        if not title:
            errors.append(f"[{rel}] missing <title>")
        else:
            titles.setdefault(title, []).append(rel)

        # description
        desc = meta_content(p.metas, name="description")
        if not desc or not desc.strip():
            errors.append(f"[{rel}] missing meta description")
        else:
            descriptions.setdefault(desc.strip(), []).append(rel)

        # canonical
        canon = None
        for link in p.links:
            if link.get("rel", "").lower() == "canonical":
                canon = link.get("href", "")
        if not canon:
            errors.append(f"[{rel}] missing canonical link")
        else:
            if not canon.startswith(CANONICAL_BASE):
                errors.append(f"[{rel}] canonical must start with {CANONICAL_BASE} (got {canon})")
            if expected_canon and canon != expected_canon:
                errors.append(f"[{rel}] canonical should be {expected_canon} (got {canon})")

        # Open Graph + Twitter
        for prop in ("og:title", "og:description", "og:url", "og:image"):
            if not meta_content(p.metas, prop=prop):
                errors.append(f"[{rel}] missing {prop} metadata")
        for nm in ("twitter:card", "twitter:title", "twitter:description", "twitter:image"):
            if not meta_content(p.metas, name=nm):
                errors.append(f"[{rel}] missing {nm} metadata")

        # one H1
        if p.h1_count != 1:
            errors.append(f"[{rel}] expected exactly one <h1>, found {p.h1_count}")

        # main landmark
        if "<main" not in raw:
            errors.append(f"[{rel}] missing <main> landmark")

        # skip link -> #main target
        if "#main" not in p.anchors:
            errors.append(f'[{rel}] missing skip link to "#main"')
        elif "main" not in p.ids:
            errors.append(f'[{rel}] skip link target id="main" not found')

        # 404 must be noindex
        if rel == "404.html":
            robots = meta_content(p.metas, name="robots") or ""
            if "noindex" not in robots.lower():
                errors.append("[404.html] must set meta robots noindex")

        # image alt
        for img in p.imgs:
            if not img.get("alt", "").strip():
                errors.append(f"[{rel}] <img> missing non-empty alt (src={img.get('src', '?')})")

        # banned claims
        low = raw.lower()
        for phrase in BANNED_CLAIMS:
            if phrase in low:
                errors.append(f'[{rel}] banned unsupported claim: "{phrase}"')

        # runtime assets must be local
        for link in p.links:
            rel_attr = link.get("rel", "").lower()
            href = link.get("href", "")
            if rel_attr in RUNTIME_ASSET_RELS and href and is_external(href):
                errors.append(f"[{rel}] runtime asset must be local, not {href}")
        for src in p.scripts:
            if is_external(src):
                errors.append(f"[{rel}] script must be local, not {src}")
        for img in p.imgs:
            if is_external(img.get("src", "")):
                errors.append(f"[{rel}] image must be local, not {img.get('src')}")

        # local link + anchor resolution
        page_rel = Path(rel)
        link_hrefs = [l.get("href", "") for l in p.links]
        for url in p.anchors + link_hrefs + p.scripts + [i.get("src", "") for i in p.imgs]:
            if not url:
                continue
            if url.startswith(("mailto:", "tel:", "data:")):
                continue
            if is_external(url):
                continue
            frag = urldefrag(url)[1]
            base = urldefrag(url)[0]
            if base in ("", None):
                # same-page anchor
                if frag and frag not in p.ids:
                    errors.append(f'[{rel}] anchor "#{frag}" has no matching id')
                continue
            target = resolve_local(page_rel, url)
            try:
                target.relative_to(SITE)
            except ValueError:
                errors.append(f"[{rel}] link escapes site root: {url}")
                continue
            if not target.exists():
                errors.append(f"[{rel}] broken local link: {url} -> {target.relative_to(REPO_ROOT)}")
            elif frag and target.suffix == ".html":
                tp = PageParser()
                tp.feed(target.read_text(encoding="utf-8"))
                if frag not in tp.ids:
                    errors.append(f'[{rel}] link "{url}" points to missing id "#{frag}"')

    # uniqueness
    for title, pages in titles.items():
        if len(pages) > 1:
            errors.append(f"duplicate <title> across pages {pages}: {title!r}")
    for desc, pages in descriptions.items():
        if len(pages) > 1:
            errors.append(f"duplicate meta description across pages {pages}")


def check_sitemap(errors):
    fpath = SITE / "sitemap.xml"
    if not fpath.is_file():
        errors.append("[sitemap.xml] missing")
        return
    try:
        root = ET.fromstring(fpath.read_text(encoding="utf-8"))
    except ET.ParseError as exc:
        errors.append(f"[sitemap.xml] invalid XML: {exc}")
        return
    ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    locs = {el.text.strip() for el in root.findall(".//s:loc", ns)}
    expected = {f"{CANONICAL_BASE}/", f"{CANONICAL_BASE}/ethics/"}
    if locs != expected:
        errors.append(f"[sitemap.xml] expected {sorted(expected)}, got {sorted(locs)}")
    for loc in locs:
        if "404" in loc:
            errors.append(f"[sitemap.xml] must not list a 404 URL: {loc}")


def check_robots(errors):
    fpath = SITE / "robots.txt"
    if not fpath.is_file():
        errors.append("[robots.txt] missing")
        return
    text = fpath.read_text(encoding="utf-8")
    needle = f"{CANONICAL_BASE}/sitemap.xml"
    if not re.search(r"(?im)^\s*Sitemap:\s*" + re.escape(needle) + r"\s*$", text):
        errors.append(f"[robots.txt] must reference Sitemap: {needle}")


def main() -> int:
    if not SITE.is_dir():
        print(f"ERROR: site directory not found at {SITE}", file=sys.stderr)
        return 2

    errors: list = []
    check_pages(errors)
    check_sitemap(errors)
    check_robots(errors)

    if errors:
        print("Site validation FAILED:\n", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        print(f"\n{len(errors)} problem(s) found.", file=sys.stderr)
        return 1

    print("Site validation passed: all checks OK.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
