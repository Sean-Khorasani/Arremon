#!/usr/bin/env python3
"""Validate generated Arremon site: internal links, anchors, assets, XML/JSON.

Usage: python3 scripts/check_site_links.py [site-dir]
Returns non-zero if any broken local link/anchor, missing asset, malformed XML
or invalid JSON is found. External URLs are not fetched (deterministic/offline).
"""
from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

BASE_URL = "https://sean-khorasani.github.io/Arremon/"


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []  # (attr, value)
        self.ids: set[str] = set()
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if "id" in d and d["id"]:
            self.ids.add(d["id"])
        if tag == "a" and "name" in d and d["name"]:
            self.ids.add(d["name"])
        for attr in ("href", "src"):
            if attr in d and d[attr] is not None:
                self.links.append((attr, d[attr]))
        if tag == "link" and d.get("href"):
            self.links.append(("href", d["href"]))
        if tag == "meta" and (d.get("property") or d.get("name")) in ("og:url",):
            if d.get("content"):
                self.links.append(("meta", d["content"]))
        if tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def is_external(url: str) -> bool:
    if not url:
        return True
    if url.startswith(("#", "mailto:", "tel:", "data:", "javascript:", "//")):
        return True
    parts = urlsplit(url)
    return bool(parts.scheme) and parts.scheme not in ("http", "https") or bool(parts.netloc)


def main() -> int:
    site = Path(sys.argv[1] if len(sys.argv) > 1 else "website/dist")
    if not site.is_absolute():
        site = Path.cwd() / site
    if not (site / "index.html").is_file():
        print(f"site not built: {site}", file=sys.stderr)
        return 2
    site = site.resolve()
    errors: list[str] = []
    warnings: list[str] = []
    parsed: dict[Path, LinkParser] = {}
    html_files = sorted(site.rglob("*.html"))
    checked_links = 0

    def load(p: Path) -> LinkParser:
        if p not in parsed:
            lp = LinkParser()
            lp.feed(p.read_text(errors="replace"))
            parsed[p] = lp
        return parsed[p]

    def resolve(page: Path, link: str) -> tuple[Path, str] | None:
        link = link.strip()
        if not link:
            return None
        if link.startswith("/"):
            # root-relative: treat relative to site root
            target_rel = link.lstrip("/")
            parts = urlsplit(target_rel)
            path = unquote(parts.path)
            target = site / path
        else:
            parts = urlsplit(link)
            if parts.scheme or parts.netloc:
                return None
            path = unquote(parts.path)
            if not path:
                return page, parts.fragment
            target = (page.parent / path)
        frag = urlsplit(link).fragment
        return target, frag

    for page in html_files:
        relpage = page.relative_to(site)
        lp = load(page)
        # required head metadata
        text = page.read_text(errors="replace")
        if "\x00" in text:
            errors.append(f"{relpage}: contains NUL/placeholder token")
        if "<title>" not in text:
            errors.append(f"{relpage}: missing <title>")
        for attr, raw in lp.links:
            raw = (raw or "").strip()
            if attr == "meta":
                continue
            if is_external(raw):
                continue
            res = resolve(page, raw)
            if res is None:
                continue
            target, frag = res
            checked_links += 1
            # Normalize candidate
            cand = target
            found: Path | None = None
            if cand.is_file():
                found = cand
            elif (cand / "index.html").is_file():
                found = cand / "index.html"
            elif cand.is_dir():
                found = None
            if found is None:
                # Try with trailing slash stripped / decoded percent
                alt = Path(str(cand).rstrip("/"))
                if alt.is_file():
                    found = alt
                elif (alt / "index.html").is_file():
                    found = alt / "index.html"
            if found is None:
                errors.append(f"{relpage}: broken {attr} -> {raw}")
                continue
            if frag:
                if found.suffix.lower() not in (".html", ".htm"):
                    warnings.append(f"{relpage}: fragment on non-HTML target {raw}")
                else:
                    ids = load(found).ids
                    if unquote(frag) not in ids:
                        errors.append(f"{relpage}: missing anchor #{frag} in {found.relative_to(site)} (from {raw})")

    # CSS url(...) validation
    for css in sorted(site.rglob("*.css")):
        text = css.read_text(errors="replace")
        for m in re.finditer(r"url\((?:['\"])?([^)'\"]+)", text):
            raw = m.group(1).strip()
            if not raw or raw.startswith(("data:", "http:", "https:", "#", "//")):
                continue
            target = (css.parent / raw).resolve()
            if not target.exists():
                errors.append(f"{css.relative_to(site)}: missing CSS asset {raw}")

    # XML validation
    for name in ("sitemap.xml", "feed.xml"):
        p = site / name
        if not p.is_file():
            errors.append(f"missing {name}")
            continue
        try:
            root = ET.parse(p).getroot()
        except ET.ParseError as e:
            errors.append(f"{name}: XML parse error: {e}")
            continue
        if name == "sitemap.xml":
            ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
            urls = [e.text or "" for e in root.findall("s:url/s:loc", ns)]
            if len(urls) < 50:
                errors.append(f"sitemap.xml: unexpectedly few URLs ({len(urls)})")
            for u in urls:
                if not u.startswith(BASE_URL):
                    errors.append(f"sitemap.xml: URL outside base: {u}")
                    continue
                rel = u[len(BASE_URL):]
                target = site / rel
                ok = target.is_file() or (target / "index.html").is_file() or rel.rstrip("/") == ""
                if not ok:
                    errors.append(f"sitemap.xml: target missing for {u}")
        else:
            ns = {"a": "http://www.w3.org/2005/Atom"}
            entries = root.findall("a:entry", ns)
            if not entries:
                errors.append("feed.xml: no entries")
            for e in entries:
                link = e.find("a:link", ns)
                if link is None or not (link.get("href") or "").startswith(BASE_URL):
                    errors.append("feed.xml: entry missing valid link")
                if e.find("a:title", ns) is None or not (e.findtext("a:title", default="", namespaces=ns)):
                    errors.append("feed.xml: entry missing title")

    # JSON validation
    si_path = site / "search-index.json"
    if not si_path.is_file():
        errors.append("missing search-index.json")
    else:
        try:
            si = json.loads(si_path.read_text())
            if not isinstance(si, list) or len(si) < 40:
                errors.append(f"search-index.json: expected list of >=40 entries, got {len(si) if isinstance(si, list) else type(si)}")
            else:
                for item in si:
                    if not item.get("title") or "url" not in item:
                        errors.append("search-index.json: entry missing title/url")
                    url = item.get("url", "")
                    target = site / url
                    if not (target / "index.html").is_file() and not (target.is_file()) and url != "":
                        errors.append(f"search-index.json: missing target route '{url}'")
        except Exception as e:
            errors.append(f"search-index.json: invalid JSON: {e}")

    man_path = site / "site.webmanifest"
    if not man_path.is_file():
        errors.append("missing site.webmanifest")
    else:
        try:
            man = json.loads(man_path.read_text())
            for icon in man.get("icons", []):
                if not (site / icon.get("src", "")).is_file():
                    errors.append(f"site.webmanifest: missing icon {icon.get('src')}")
        except Exception as e:
            errors.append(f"site.webmanifest: invalid JSON: {e}")

    for name in ("robots.txt", ".nojekyll", "assets/site.css", "assets/site.js",
                 "assets/img/social-preview.png", "assets/img/logo-mark.svg",
                 "assets/img/architecture.svg", "assets/img/guardrail-architecture.svg"):
        if not (site / name).exists():
            errors.append(f"missing required output: {name}")

    if errors:
        print(f"SITE-LINKS-FAIL: {len(errors)} error(s)", file=sys.stderr)
        for e in errors[:60]:
            print("  " + e, file=sys.stderr)
        if len(errors) > 60:
            print(f"  ... and {len(errors) - 60} more", file=sys.stderr)
        return 1
    print(f"SITE-LINKS-PASS: {len(html_files)} HTML pages, {checked_links} internal links/assets checked, "
          f"sitemap/feed/search/manifest valid" + (f", {len(warnings)} warnings" if warnings else ""))
    if warnings:
        for w in warnings[:10]:
            print("  warning:", w)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
