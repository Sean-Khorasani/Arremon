#!/usr/bin/env python3
"""Dependency-free static site generator for the Arremon website.

Converts docs/, tutorials, comparisons, blog posts, papers, examples, press
materials and project policies into a static site under website/dist/ with
client-side search, Atom feed, sitemap, robots.txt, JSON-LD and OpenGraph meta.

Usage:
  python3 scripts/build_website.py [--out website/dist] [--strict]

Requires Python 3.9+ only (standard library).
"""
from __future__ import annotations

import argparse
import html
import json
import os
import posixpath
import re
import shutil
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "website" / "dist"
BASE_URL = "https://sean-khorasani.github.io/Arremon/"
REPO_URL = "https://github.com/Sean-Khorasani/Arremon"
RELEASE_URL = f"{REPO_URL}/releases/tag/v0.8.1"
RELEASE_DOWNLOAD = f"{REPO_URL}/releases/download/v0.8.1"
SITE_TITLE = "Arremon"
SITE_DESCRIPTION = (
    "Arremon is a compact C11 web server and reverse proxy for modern protocols: "
    "HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS, FastCGI, WebSocket/SSE, API gateway, "
    "native modules, WASM filters and zero-downtime reloads."
)
DEFAULT_DATE = "2026-12-30"


def version() -> str:
    text = (ROOT / "src" / "common.h").read_text(errors="replace")
    m = re.search(r'#define\s+MF_VERSION\s+"([^"]+)"', text)
    return m.group(1) if m else "0.8.1"


VERSION = version()


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------

def slugify(text: str) -> str:
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text).strip().lower()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"\s+", "-", text)
    text = re.sub(r"-+", "-", text).strip("-")
    return text or "section"


@dataclass
class Rendered:
    html: str
    title: str = ""
    headings: list[tuple[int, str, str]] = field(default_factory=list)


class MarkdownRenderer:
    def __init__(self, src_rel: str, route: str, site: "Site", link_rewriter: Callable[[str, bool], str]):
        self.src_rel = src_rel
        self.route = route
        self.site = site
        self.rewrite_link = link_rewriter
        self.headings: list[tuple[int, str, str]] = []
        self.used_ids: dict[str, int] = {}

    def unique_id(self, text: str) -> str:
        base = slugify(text)
        n = self.used_ids.get(base, 0)
        self.used_ids[base] = n + 1
        return base if n == 0 else f"{base}-{n}"

    # ---- inline ---------------------------------------------------------
    def inline(self, text: str) -> str:
        tokens: dict[str, str] = {}

        def stash(val: str) -> str:
            key = f"\x00{len(tokens)}\x00"
            tokens[key] = val
            return key

        # Hard line breaks (two trailing spaces)
        text = re.sub(r" {2,}\n", "\x00BR\x00", text)

        # Backslash escapes
        text = re.sub(r"\\([\\`*_{}\[\]()#+\-.!~|])", lambda m: stash(html.escape(m.group(1))), text)

        # Code spans
        def code_span(m: re.Match) -> str:
            return stash(f"<code>{html.escape(m.group(2).strip())}</code>")

        text = re.sub(r"(`+)(.+?)\1", code_span, text, flags=re.S)

        # Autolinks: <https://...> and <user@example.com>
        def autolink(m: re.Match) -> str:
            url = m.group(1)
            safe = html.escape(url, quote=True)
            return stash(f'<a href="{safe}">{html.escape(url)}</a>')

        text = re.sub(r"<((?:https?://|mailto:)[^<>\s]+)>", autolink, text)

        def email_link(m: re.Match) -> str:
            addr = m.group(1)
            return stash(f'<a href="mailto:{html.escape(addr, quote=True)}">{html.escape(addr)}</a>')

        text = re.sub(r"<([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})>", email_link, text)

        # Images and links (manual scan for balanced brackets/parens)
        out: list[str] = []
        i = 0
        n = len(text)
        while i < n:
            is_image = text.startswith("![", i)
            if is_image or text[i] == "[":
                start = i + (2 if is_image else 1)
                depth = 1
                j = start
                while j < n and depth:
                    if text[j] == "\\":
                        j += 2
                        continue
                    if text[j] == "[":
                        depth += 1
                    elif text[j] == "]":
                        depth -= 1
                    j += 1
                if depth == 0 and j < n and text[j] == "(":
                    label = text[start:j - 1]
                    k = j + 1
                    pdepth = 1
                    in_quote = None
                    while k < n and pdepth:
                        c = text[k]
                        if c == "\\":
                            k += 2
                            continue
                        if in_quote:
                            if c == in_quote:
                                in_quote = None
                        elif c in "\"'":
                            in_quote = c
                        elif c == "(":
                            pdepth += 1
                        elif c == ")":
                            pdepth -= 1
                        k += 1
                    if pdepth == 0:
                        inner = text[j + 1:k - 1].strip()
                        dest, title = inner, ""
                        tm = re.match(r'^(\S+)(?:\s+["\'](.*)["\'])$', inner, flags=re.S)
                        if tm:
                            dest, title = tm.group(1), tm.group(2)
                        if dest.startswith("<") and dest.endswith(">"):
                            dest = dest[1:-1]
                        dest = dest.replace("\\(", "(").replace("\\)", ")")
                        href = self.rewrite_link(html.unescape(dest), is_image)
                        if is_image:
                            alt = html.escape(re.sub(r"[*_`]", "", label), quote=True)
                            tag = f'<img src="{html.escape(href, quote=True)}" alt="{alt}" loading="lazy">'
                        else:
                            label_html = self.inline(label)
                            title_attr = f' title="{html.escape(title, quote=True)}"' if title else ""
                            ext = ""
                            if re.match(r"^https?://", href) and "github.com/Sean-Khorasani/Arremon" not in href:
                                ext = ' rel="noopener noreferrer"'
                            elif re.match(r"^https?://github\.com/", href):
                                ext = ' rel="noopener noreferrer"'
                            tag = f'<a href="{html.escape(href, quote=True)}"{title_attr}{ext}>{label_html}</a>'
                        out.append(stash(tag))
                        i = k
                        continue
            out.append(text[i])
            i += 1
        text = "".join(out)

        # Escape remaining HTML, preserving token placeholders
        text = html.escape(text, quote=False)

        # Formatting
        text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
        text = re.sub(r"(?<![\w])__(.+?)__(?![\w])", r"<strong>\1</strong>", text)
        text = re.sub(r"~~(.+?)~~", r"<del>\1</del>", text)
        text = re.sub(r"(?<!\*)\*(?!\s)(.+?)(?<!\s)\*(?!\*)", r"<em>\1</em>", text)
        text = re.sub(r"(?<![\w])_(?!\s)(.+?)(?<!\s)_(?![\w])", r"<em>\1</em>", text)

        # Restore tokens (iteratively for nested placeholders)
        for _ in range(12):
            changed = False
            for key, val in tokens.items():
                if key in text:
                    text = text.replace(key, val)
                    changed = True
            if not changed:
                break
        text = text.replace("\x00BR\x00", "<br>\n")
        return text

    # ---- block parsing --------------------------------------------------
    def render(self, markdown_text: str) -> str:
        lines = markdown_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        return self.parse_blocks(lines)

    def is_block_start(self, lines: list[str], i: int) -> bool:
        line = lines[i]
        if not line.strip():
            return True
        if re.match(r"^\s{0,3}(#{1,6})\s+", line):
            return True
        if re.match(r"^\s{0,3}(```|~~~)", line):
            return True
        if re.match(r"^\s{0,3}([-*_])(?:\s*\1){2,}\s*$", line):
            return True
        if re.match(r"^\s{0,3}>\s?", line):
            return True
        if re.match(r"^\s{0,3}([-*+]|\d+[.)])\s+", line):
            return True
        if re.match(r"^\s{0,3}<[A-Za-z!/]", line):
            return True
        if "|" in line and i + 1 < len(lines) and re.match(
                r"^\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?\s*$", lines[i + 1]):
            return True
        return False

    def parse_blocks(self, lines: list[str]) -> str:
        out: list[str] = []
        i = 0
        n = len(lines)
        while i < n:
            line = lines[i]
            if not line.strip():
                i += 1
                continue
            # Fenced code
            fm = re.match(r"^(\s{0,3})(```+|~~~+)\s*([^\s`]*)\s*$", line)
            if fm:
                indent = len(fm.group(1))
                fence = fm.group(2)
                lang = fm.group(3)
                i += 1
                code_lines: list[str] = []
                close_re = re.compile(r"^\s{0,3}" + re.escape(fence[0]) + "{" + str(len(fence)) + r",}\s*$")
                while i < n and not close_re.match(lines[i]):
                    cl = lines[i]
                    if indent and cl.startswith(" " * indent):
                        cl = cl[indent:]
                    code_lines.append(cl)
                    i += 1
                if i < n:
                    i += 1
                cls = f' class="language-{html.escape(lang)}"' if lang else ""
                out.append(f'<div class="code-block"><pre><code{cls}>'
                           f'{html.escape(chr(10).join(code_lines))}</code></pre></div>')
                continue
            # Heading
            hm = re.match(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$", line)
            if hm:
                level = len(hm.group(1))
                raw = hm.group(2)
                hid = self.unique_id(re.sub(r"[`*_]", "", raw))
                content = self.inline(raw)
                self.headings.append((level, hid, re.sub(r"[`*_]", "", raw)))
                anchor = f'<a class="heading-anchor" href="#{hid}" aria-hidden="true">#</a>'
                out.append(f'<h{level} id="{hid}">{content}{anchor}</h{level}>')
                i += 1
                continue
            # Horizontal rule
            if re.match(r"^\s{0,3}([-*_])(?:\s*\1){2,}\s*$", line):
                out.append("<hr>")
                i += 1
                continue
            # Blockquote
            if re.match(r"^\s{0,3}>\s?", line):
                bq: list[str] = []
                while i < n and (re.match(r"^\s{0,3}>\s?", lines[i]) or
                                 (not lines[i].strip() and i + 1 < n and re.match(r"^\s{0,3}>\s?", lines[i + 1]))):
                    bq.append(re.sub(r"^\s{0,3}>\s?", "", lines[i]))
                    i += 1
                out.append("<blockquote>" + self.parse_blocks(bq) + "</blockquote>")
                continue
            # Table
            if "|" in line and i + 1 < n and re.match(
                    r"^\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?\s*$", lines[i + 1]):
                header = self.split_table_row(line)
                aligns = []
                for cell in self.split_table_row(lines[i + 1]):
                    c = cell.strip()
                    if c.startswith(":") and c.endswith(":"):
                        aligns.append("center")
                    elif c.endswith(":"):
                        aligns.append("right")
                    else:
                        aligns.append("left")
                i += 2
                rows: list[list[str]] = []
                while i < n and "|" in lines[i] and lines[i].strip():
                    if re.match(r"^\s{0,3}(#{1,6})\s+", lines[i]) or re.match(r"^\s{0,3}(```|~~~)", lines[i]):
                        break
                    rows.append(self.split_table_row(lines[i]))
                    i += 1
                t = ['<div class="table-wrap"><table><thead><tr>']
                for ci, cell in enumerate(header):
                    al = aligns[ci] if ci < len(aligns) else "left"
                    t.append(f'<th style="text-align:{al}">{self.inline(cell.strip())}</th>')
                t.append("</tr></thead><tbody>")
                for row in rows:
                    t.append("<tr>")
                    for ci in range(len(header)):
                        cell = row[ci] if ci < len(row) else ""
                        al = aligns[ci] if ci < len(aligns) else "left"
                        t.append(f'<td style="text-align:{al}">{self.inline(cell.strip())}</td>')
                    t.append("</tr>")
                t.append("</tbody></table></div>")
                out.append("".join(t))
                continue
            # List
            if re.match(r"^\s{0,3}([-*+]|\d+[.)])\s+", line):
                html_list, i = self.parse_list(lines, i)
                out.append(html_list)
                continue
            # Raw HTML block
            if re.match(r"^\s{0,3}<[A-Za-z!/]", line):
                raw_lines = [line]
                i += 1
                while i < n and lines[i].strip():
                    raw_lines.append(lines[i])
                    i += 1
                out.append("\n".join(raw_lines))
                continue
            # Paragraph
            para = [line]
            i += 1
            while i < n and lines[i].strip() and not self.is_block_start(lines, i):
                para.append(lines[i])
                i += 1
            out.append("<p>" + self.inline("\n".join(para)) + "</p>")
        return "\n".join(out)

    def split_table_row(self, line: str) -> list[str]:
        s = line.strip()
        if s.startswith("|"):
            s = s[1:]
        if s.endswith("|") and not s.endswith("\\|"):
            s = s[:-1]
        cells: list[str] = []
        cur = ""
        esc = False
        code = False
        for ch in s:
            if esc:
                cur += ch
                esc = False
            elif ch == "\\":
                esc = True
                cur += ch
            elif ch == "`":
                code = not code
                cur += ch
            elif ch == "|" and not code:
                cells.append(cur)
                cur = ""
            else:
                cur += ch
        cells.append(cur)
        return [c.strip().replace("\\|", "|") for c in cells]

    LIST_RE = re.compile(r"^( *)([-*+]|\d+[.)])\s+(.*)$")

    def parse_list(self, lines: list[str], i: int) -> tuple[str, int]:
        first = self.LIST_RE.match(lines[i])
        assert first
        base_indent = len(first.group(1))
        ordered = bool(re.match(r"\d", first.group(2)))
        start_num = int(re.match(r"\d+", first.group(2)).group(0)) if ordered else 1
        tag = "ol" if ordered else "ul"
        start_attr = f' start="{start_num}"' if ordered and start_num != 1 else ""
        items: list[str] = []
        n = len(lines)
        while i < n:
            m = self.LIST_RE.match(lines[i])
            if not m or len(m.group(1)) != base_indent:
                break
            marker_ordered = bool(re.match(r"\d", m.group(2)))
            if marker_ordered != ordered:
                break
            first_text = m.group(3)
            i += 1
            cont: list[str] = []
            while i < n:
                ln = lines[i]
                if not ln.strip():
                    # include blank only if continuation follows indented or nested
                    j = i
                    while j < n and not lines[j].strip():
                        j += 1
                    if j < n and len(lines[j]) - len(lines[j].lstrip(" ")) > base_indent:
                        cont.append("")
                        i += 1
                        continue
                    break
                nm = self.LIST_RE.match(ln)
                if nm:
                    if len(nm.group(1)) > base_indent:
                        cont.append(ln)
                        i += 1
                        continue
                    break
                ind = len(ln) - len(ln.lstrip(" "))
                if ind > base_indent:
                    cont.append(ln)
                    i += 1
                    continue
                if re.match(r"^\s{0,3}(#{1,6})\s+", ln) or re.match(r"^\s{0,3}(```|~~~)", ln) \
                        or re.match(r"^\s{0,3}>\s?", ln) or re.match(r"^\s{0,3}<[A-Za-z!/]", ln):
                    break
                if re.match(r"^\s{0,3}([-*_])(?:\s*\1){2,}\s*$", ln):
                    break
                # Lazy continuation of the item paragraph
                cont.append(ln)
                i += 1
            task = ""
            tm = re.match(r"^\[([ xX])\]\s+(.*)$", first_text)
            if tm:
                checked = " checked" if tm.group(1).lower() == "x" else ""
                task = f'<input type="checkbox" disabled{checked}> '
                first_text = tm.group(2)
            if cont:
                nonblank = [len(l) - len(l.lstrip(" ")) for l in cont if l.strip()]
                dedent = min(nonblank) if nonblank else 0
                sub_lines = [first_text] + [(l[dedent:] if l.strip() else "") for l in cont]
                inner = self.parse_blocks(sub_lines)
                inner = re.sub(r"^<p>(.*?)</p>", lambda mm: mm.group(1), inner, count=1, flags=re.S)
            else:
                inner = self.inline(first_text)
            cls = ' class="task-item"' if tm else ""
            items.append(f"<li{cls}>{task}{inner}</li>")
        attrs = start_attr
        return f"<{tag}{attrs}>" + "\n".join(items) + f"</{tag}>", i


# ---------------------------------------------------------------------------
# Site model and link rewriting
# ---------------------------------------------------------------------------

@dataclass
class Page:
    src_rel: str
    route: str
    output: Path
    title: str
    summary: str
    date: str
    tags: list[str]
    section: str
    kind: str
    markdown: str = ""
    extra_html: str = ""
    content_html: str = ""
    headings: list[tuple[int, str, str]] = field(default_factory=list)


ROOT_SPECIAL_ROUTES = {
    "README.md": "",
    "CHANGELOG.md": "changelog/",
    "SECURITY.md": "security/",
    "ROADMAP.md": "roadmap/",
    "CONTRIBUTING.md": "community/contributing/",
    "CODE_OF_CONDUCT.md": "community/code-of-conduct/",
    "SUPPORT.md": "community/support/",
    "GOVERNANCE.md": "community/governance/",
    "MAINTAINERS.md": "community/maintainers/",
    "NOTICE": "community/notice/",
    "TRADEMARKS.md": "community/trademarks/",
    "LICENSE": "license/",
    "CITATION.cff": "citation/",
}

DIR_ROUTES = {
    "": "",
    "docs": "docs/",
    "docs/blog": "blog/",
    "docs/tutorials": "tutorials/",
    "docs/comparisons": "comparisons/",
    "docs/papers": "papers/",
    "docs/launch": "docs/launch/",
    "examples": "examples/",
    "press": "press/",
    "community": "community/",
}


class Site:
    def __init__(self, out: Path, strict: bool = False):
        self.out = out
        self.strict = strict
        self.pages: dict[str, Page] = {}
        self.route_to_output: dict[str, Path] = {}
        self.special_pages: list[Page] = []
        self.assets_copied: set[str] = set()
        self.missing_links: list[tuple[str, str]] = []

    # All markdown-ish source files
    def discover_sources(self) -> list[tuple[str, str, str]]:
        """Return (rel_path, kind, section)."""
        items: list[tuple[str, str, str]] = []

        def add(rel: str, kind: str, section: str) -> None:
            if (ROOT / rel).is_file():
                items.append((rel, kind, section))

        for rel in ("CHANGELOG.md", "SECURITY.md", "ROADMAP.md", "CONTRIBUTING.md",
                    "CODE_OF_CONDUCT.md", "SUPPORT.md", "GOVERNANCE.md", "MAINTAINERS.md",
                    "NOTICE", "TRADEMARKS.md", "LICENSE", "CITATION.cff"):
            add(rel, "root", "project")
        if (ROOT / "docs").is_dir():
            for p in sorted((ROOT / "docs").glob("*.md")):
                rel = p.relative_to(ROOT).as_posix()
                if p.name == "README.md":
                    continue
                add(rel, "doc", "docs")
            for folder, kind, section in (("blog", "blog", "blog"), ("tutorials", "tutorial", "tutorials"),
                                          ("comparisons", "comparison", "comparisons"),
                                          ("papers", "paper", "papers"), ("launch", "launch", "launch")):
                d = ROOT / "docs" / folder
                if d.is_dir():
                    for p in sorted(d.glob("*.md")):
                        rel = p.relative_to(ROOT).as_posix()
                        add(rel, kind, section)
        if (ROOT / "press").is_dir():
            for p in sorted((ROOT / "press").glob("*.md")):
                rel = p.relative_to(ROOT).as_posix()
                add(rel, "press", "press")
        if (ROOT / "examples").is_dir():
            ex_readme = ROOT / "examples" / "README.md"
            if ex_readme.is_file():
                add("examples/README.md", "examples", "examples")
            for d in sorted((ROOT / "examples").iterdir()):
                if d.is_dir() and (d / "README.md").is_file():
                    add(f"examples/{d.name}/README.md", "example", "examples")
        return items

    def route_for(self, rel: str) -> str:
        rel = rel.lstrip("./") if rel.startswith("./") else rel
        if rel in ROOT_SPECIAL_ROUTES:
            return ROOT_SPECIAL_ROUTES[rel]
        if rel.startswith("docs/"):
            parts = rel.split("/")
            if len(parts) == 2:
                return f"docs/{Path(parts[1]).stem.lower().replace('_', '-')}/"
            folder = parts[1]
            stem = Path(parts[-1]).stem.lower()
            if folder == "blog":
                return f"blog/{stem}/"
            if folder == "tutorials":
                return f"tutorials/{stem}/"
            if folder == "comparisons":
                return f"comparisons/{stem}/"
            if folder == "papers":
                return f"papers/{stem}/"
            if folder == "launch":
                return f"docs/launch/{stem}/"
        if rel == "press/README.md":
            return "press/"
        if rel.startswith("press/"):
            return f"press/{Path(rel).stem.lower()}/"
        if rel == "examples/README.md":
            return "examples/"
        if rel.startswith("examples/") and rel.endswith("/README.md"):
            name = rel.split("/")[1].lower()
            return f"examples/{name}/"
        return ""

    @staticmethod
    def parse_front_matter(text: str) -> tuple[dict[str, object], str]:
        if not text.startswith("---\n"):
            return {}, text
        end = text.find("\n---", 4)
        if end == -1:
            return {}, text
        fm_text = text[4:end]
        body = text[end + 4:]
        if body.startswith("\n"):
            body = body[1:]
        meta: dict[str, object] = {}
        current_key = None
        current_fold = False
        buf: list[str] = []
        for line in fm_text.split("\n"):
            if current_key and (line.startswith("  ") or line.startswith("\t")):
                buf.append(line.strip())
                continue
            if current_key and current_fold:
                meta[current_key] = " ".join(buf).strip()
            if line.strip().startswith("#") or not line.strip():
                continue
            m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
            if not m:
                continue
            key, val = m.group(1), m.group(2).strip()
            if val in (">", ">-", "|", "|-"):
                current_key, current_fold, buf = key, True, []
                continue
            current_key = None
            current_fold = False
            if val.startswith("[") and val.endswith("]"):
                meta[key] = [x.strip().strip("\"'") for x in val[1:-1].split(",") if x.strip()]
            elif (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
                meta[key] = val[1:-1]
            else:
                meta[key] = val
        if current_key and current_fold:
            meta[current_key] = " ".join(buf).strip()
        return meta, body

    def first_heading(self, text: str) -> str:
        for line in text.split("\n"):
            m = re.match(r"^#\s+(.+?)\s*#*\s*$", line)
            if m:
                return re.sub(r"[`*_]", "", m.group(1)).strip()
        return ""

    def first_paragraph(self, text: str) -> str:
        in_fence = False
        para: list[str] = []
        for line in text.split("\n"):
            if line.strip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            if not line.strip():
                if para:
                    break
                continue
            if re.match(r"^#{1,6}\s", line) or line.strip().startswith(("|", ">", "- ", "* ", "<!--")):
                if para:
                    break
                continue
            para.append(line.strip())
        txt = " ".join(para)
        txt = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", txt)
        txt = re.sub(r"[`*_]", "", txt)
        txt = re.sub(r"<[^>]+>", "", txt)
        return txt.strip()

    def prepare_pages(self) -> None:
        for rel, kind, section in self.discover_sources():
            p = ROOT / rel
            text = p.read_text(errors="replace")
            if p.suffix in (".md", ".markdown"):
                meta, body = self.parse_front_matter(text)
            else:
                meta, body = {}, text
            route = self.route_for(rel)
            title = str(meta.get("title") or self.first_heading(body) or Path(rel).stem.replace("-", " ").title())
            summary = str(meta.get("summary") or meta.get("description") or self.first_paragraph(body))
            if len(summary) > 220:
                summary = summary[:217].rsplit(" ", 1)[0] + "…"
            date = str(meta.get("date") or DEFAULT_DATE)
            tags_raw = meta.get("tags") or []
            if isinstance(tags_raw, str):
                tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
            else:
                tags = [str(t) for t in tags_raw]  # type: ignore[arg-type]
            page = Page(src_rel=rel, route=route, output=self.out / route / "index.html",
                        title=title, summary=summary, date=date, tags=tags,
                        section=section, kind=kind, markdown=body)
            if route in self.pages:
                # prefer non-example over examples/README fallback clash
                print(f"warning: duplicate route {route} for {rel} and {self.pages[route].src_rel}", file=sys.stderr)
            self.pages[route] = page
            self.route_to_output[route] = page.output
        # Build route lookup by source path
        self.src_to_route = {p.src_rel: route for route, p in self.pages.items()}

    # ---- link rewriting -------------------------------------------------
    def rel_to(self, current_route: str, target: str) -> str:
        start = current_route.rstrip("/") or "."
        if target == "":
            if not current_route.strip("/"):
                return "./"
            rel = posixpath.relpath(".", start)
            return "./" if rel == "." else rel + "/"
        if target.endswith("/"):
            tdir = target.rstrip("/") or "."
            rel = posixpath.relpath(tdir, start)
            return "./" if rel == "." else rel + "/"
        rel = posixpath.relpath(target, start)
        return rel if rel != "." else "./"

    def rewrite_link(self, current_src: str, current_route: str, url: str, is_image: bool) -> str:
        if not url or url.startswith("#") or re.match(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|//)", url):
            return url
        if url.startswith("/"):
            return url
        path, sep, frag = url.partition("#")
        path, qsep, query = path.partition("?")
        if not path:
            return url
        base_dir = posixpath.dirname(current_src)
        resolved = posixpath.normpath(posixpath.join(base_dir, path))
        if resolved.startswith("../"):
            resolved = resolved[3:]
        if is_image:
            if resolved.startswith("press/assets/"):
                asset_rel = resolved[len("press/assets/"):]
                target = f"assets/img/{asset_rel}"
                src = ROOT / resolved
                if src.is_file():
                    self.copy_asset(src, self.out / target)
                    return self.rel_to(current_route, target) + (sep + frag if sep else "")
                return url
            src = ROOT / resolved
            if src.is_file():
                target = f"assets/repo/{resolved}"
                self.copy_asset(src, self.out / target)
                return self.rel_to(current_route, target) + (sep + frag if sep else "")
            return url
        # Links
        route = self.src_to_route.get(resolved)
        if route is None and resolved in DIR_ROUTES:
            route = DIR_ROUTES[resolved]
        if route is None and resolved.endswith("/"):
            cand = resolved.rstrip("/")
            if cand + "/README.md" in self.src_to_route:
                route = self.src_to_route[cand + "/README.md"]
            elif cand in DIR_ROUTES:
                route = DIR_ROUTES[cand]
        if route is None and resolved.endswith(".md") and not (ROOT / resolved).exists():
            # Possibly generated later; leave GitHub fallback only in strict mode warns.
            self.missing_links.append((current_src, url))
            route = None
        if route is not None:
            href = self.rel_to(current_route, route)
            if frag:
                href += "#" + frag
            if query:
                href += "?" + query
            return href
        if (ROOT / resolved).is_file():
            return f"{REPO_URL}/blob/main/{resolved}" + (f"#{frag}" if sep else "")
        if (ROOT / resolved).is_dir():
            return f"{REPO_URL}/tree/main/{resolved}" + (f"#{frag}" if sep else "")
        # Images or unknown local asset: link to repo path if plausible
        return f"{REPO_URL}/blob/main/{resolved}" + (f"#{frag}" if sep else "")

    def copy_asset(self, src: Path, dst: Path) -> None:
        if src.is_dir():
            for p in src.rglob("*"):
                if p.is_file():
                    self.copy_asset(p, dst / p.relative_to(src))
            return
        key = str(dst)
        if key in self.assets_copied:
            return
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        self.assets_copied.add(key)

    # ---- rendering ------------------------------------------------------
    def render_page(self, page: Page) -> None:
        rewriter = lambda u, img: self.rewrite_link(page.src_rel, page.route, u, img)
        renderer = MarkdownRenderer(page.src_rel, page.route, self, rewriter)
        if page.src_rel.endswith((".md", ".markdown")):
            raw = page.markdown
            # Ensure page has a visible h1
            if not re.search(r"^#\s+", raw, flags=re.M):
                rendered = f"<h1>{html.escape(page.title)}</h1>\n" + renderer.render(raw)
            else:
                rendered = renderer.render(raw)
        else:
            escaped = html.escape(page.markdown)
            rendered = f'<h1>{html.escape(page.title)}</h1><pre class="plain-file">{escaped}</pre>'
        page.content_html = rendered
        page.headings = renderer.headings

    # ---- templates ------------------------------------------------------
    def layout(self, page: Page | None, *, title: str, description: str, content: str,
               route: str, section: str = "", toc: list[tuple[int, str, str]] | None = None,
               extra_head: str = "", body_class: str = "", custom_route: str | None = None) -> str:
        rel = "../" * route.rstrip("/").count("/") if route.strip("/") else ""
        if route.strip("/") and not route.endswith("/"):
            rel = "../" * route.count("/")
        # route always ends with '/' for pages; for assets path not used here
        depth = len([p for p in route.split("/") if p])
        rel = "../" * depth
        canonical = BASE_URL + route
        full_title = f"{title} · Arremon" if title and title != "Arremon" else "Arremon — compact C11 web server & reverse proxy"
        og_image = BASE_URL + "assets/img/social-preview.png"
        jsonld = self.jsonld_for(route, title, description, page)
        nav_items = [
            ("Home", "", "home"),
            ("Docs", "docs/", "docs"),
            ("Tutorials", "tutorials/", "tutorials"),
            ("Comparisons", "comparisons/", "comparisons"),
            ("Blog", "blog/", "blog"),
            ("Papers", "papers/", "papers"),
            ("Examples", "examples/", "examples"),
            ("Downloads", "downloads/", "downloads"),
            ("Press", "press/", "press"),
        ]
        nav_html = []
        for label, r, key in nav_items:
            href = self.rel_to(route, r)
            active = ' class="active" aria-current="page"' if section == key else ""
            nav_html.append(f'<a href="{href}"{active}>{label}</a>')
        toc_html = ""
        if toc and sum(1 for l, _, _ in toc if l in (2, 3)) >= 2:
            items = []
            for level, hid, text in toc:
                if level in (2, 3):
                    items.append(f'<li class="toc-h{level}"><a href="#{hid}">{html.escape(text)}</a></li>')
            toc_html = ('<aside class="page-toc" aria-label="On this page"><div class="toc-title">On this page</div>'
                        '<ul>' + "".join(items) + "</ul></aside>")
        return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(full_title)}</title>
<meta name="description" content="{html.escape(description, quote=True)}">
<meta name="theme-color" content="#0b1020">
<link rel="canonical" href="{html.escape(canonical, quote=True)}">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Arremon">
<meta property="og:title" content="{html.escape(title, quote=True)}">
<meta property="og:description" content="{html.escape(description, quote=True)}">
<meta property="og:url" content="{html.escape(canonical, quote=True)}">
<meta property="og:image" content="{og_image}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{html.escape(title, quote=True)}">
<meta name="twitter:description" content="{html.escape(description, quote=True)}">
<meta name="twitter:image" content="{og_image}">
<link rel="icon" href="{rel}assets/img/favicon.ico" sizes="any">
<link rel="icon" type="image/png" sizes="32x32" href="{rel}assets/img/icon-32.png">
<link rel="icon" type="image/png" sizes="192x192" href="{rel}assets/img/icon-192.png">
<link rel="apple-touch-icon" href="{rel}assets/img/icon-192.png">
<link rel="manifest" href="{rel}site.webmanifest">
<link rel="alternate" type="application/atom+xml" title="Arremon Blog" href="{rel}feed.xml">
<link rel="stylesheet" href="{rel}assets/site.css">
<script>try{{var t=localStorage.getItem('arremon-theme');if(t)document.documentElement.dataset.theme=t;}}catch(e){{}}</script>
<script type="application/ld+json">{json.dumps(jsonld)}</script>
{extra_head}
</head>
<body data-root="{rel}" data-route="{html.escape(route, quote=True)}" class="{body_class}">
<a class="skip-link" href="#main">Skip to content</a>
<header class="site-header">
  <div class="header-inner">
    <a class="brand" href="{rel or './'}" aria-label="Arremon home">
      <img src="{rel}assets/img/logo-mark.svg" alt="" width="34" height="34">
      <span class="brand-name">Arremon</span>
      <span class="brand-version">v{VERSION}</span>
    </a>
    <button class="nav-toggle" type="button" aria-expanded="false" aria-controls="primary-nav" aria-label="Toggle navigation">☰</button>
    <nav id="primary-nav" class="primary-nav" aria-label="Primary">
      {''.join(nav_html)}
      <a href="{REPO_URL}" rel="noopener">GitHub ↗</a>
    </nav>
    <div class="header-actions">
      <button class="icon-btn" id="search-open" type="button" aria-label="Search site" title="Search (press /)">⌕</button>
      <button class="icon-btn" id="theme-toggle" type="button" aria-label="Toggle dark/light theme" title="Toggle theme">◐</button>
    </div>
  </div>
</header>
<main id="main" class="site-main">
{content}
</main>
<footer class="site-footer">
  <div class="footer-inner">
    <div class="footer-brand">
      <img src="{rel}assets/img/logo-mark.svg" alt="" width="28" height="28">
      <div><strong>Arremon {VERSION}</strong><br><span class="muted">Apache-2.0 · formerly Minnow</span></div>
    </div>
    <div class="footer-cols">
      <div><div class="footer-h">Project</div>
        <a href="{rel}docs/">Documentation</a><a href="{rel}tutorials/">Tutorials</a>
        <a href="{rel}comparisons/">Comparisons</a><a href="{rel}examples/">Examples</a>
        <a href="{rel}downloads/">Downloads</a></div>
      <div><div class="footer-h">Community</div>
        <a href="{rel}community/">Community</a><a href="{rel}community/contributing/">Contributing</a>
        <a href="{rel}security/">Security</a><a href="{rel}roadmap/">Roadmap</a>
        <a href="{rel}docs/good-first-issues/">Good first issues</a></div>
      <div><div class="footer-h">More</div>
        <a href="{rel}blog/">Blog</a><a href="{rel}papers/">Papers</a>
        <a href="{rel}press/">Press kit</a><a href="{rel}changelog/">Changelog</a>
        <a href="{REPO_URL}" rel="noopener">GitHub ↗</a></div>
    </div>
  </div>
  <div class="footer-bottom">Arremon is pre-1.0 open-source software. Benchmarks and heuristics have documented limitations; see the docs.</div>
</footer>
<dialog id="search-dialog" class="search-dialog" aria-label="Search documentation">
  <form method="dialog" class="search-form">
    <input id="search-input" type="search" placeholder="Search docs, tutorials, comparisons, blog…" autocomplete="off" spellcheck="false" aria-label="Search query">
    <button type="submit" class="btn ghost">Esc</button>
  </form>
  <div id="search-results" class="search-results" role="listbox" aria-live="polite"></div>
  <div class="search-hint">↑↓ navigate · Enter open · Esc close · / focus search</div>
</dialog>
<script src="{rel}assets/site.js" defer></script>
</body>
</html>
"""

    def jsonld_for(self, route: str, title: str, description: str, page: Page | None) -> dict:
        if route == "":
            return {
                "@context": "https://schema.org",
                "@graph": [
                    {
                        "@type": "WebSite",
                        "name": "Arremon",
                        "url": BASE_URL,
                        "description": SITE_DESCRIPTION,
                    },
                    {
                        "@type": "SoftwareApplication",
                        "name": "Arremon",
                        "softwareVersion": VERSION,
                        "applicationCategory": "DeveloperApplication",
                        "operatingSystem": "Linux",
                        "programmingLanguage": "C",
                        "license": "https://www.apache.org/licenses/LICENSE-2.0",
                        "codeRepository": REPO_URL,
                        "url": BASE_URL,
                        "description": SITE_DESCRIPTION,
                        "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
                    },
                ],
            }
        if page and page.kind in ("blog", "paper", "tutorial", "comparison", "doc", "example"):
            types = {"blog": "BlogPosting", "paper": "ScholarlyArticle", "tutorial": "TechArticle",
                     "comparison": "TechArticle", "doc": "TechArticle", "example": "TechArticle"}
            return {
                "@context": "https://schema.org",
                "@type": types.get(page.kind, "TechArticle"),
                "headline": page.title,
                "description": page.summary or description,
                "datePublished": page.date,
                "dateModified": page.date,
                "url": BASE_URL + route,
                "mainEntityOfPage": BASE_URL + route,
                "author": {"@type": "Organization", "name": "Arremon contributors", "url": REPO_URL},
                "publisher": {"@type": "Organization", "name": "Arremon contributors", "url": REPO_URL},
                "image": BASE_URL + "assets/img/social-preview.png",
            }
        return {"@context": "https://schema.org", "@type": "WebPage", "name": title,
                "description": description, "url": BASE_URL + route}

    def write(self, path: str, content: str) -> None:
        out = self.out / path
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(content)


# ---------------------------------------------------------------------------
# Page builders
# ---------------------------------------------------------------------------

def breadcrumb(route: str, parts: list[tuple[str, str]]) -> str:
    # parts: (label, route) including current; relative links computed later? use site.rel_to
    raise NotImplementedError


class Builder:
    def __init__(self, out: Path, strict: bool = False):
        self.site = Site(out, strict)
        self.out = out

    def rel(self, route: str, target: str) -> str:
        return self.site.rel_to(route, target)

    def run(self) -> None:
        s = self.site
        s.prepare_pages()
        (self.out).mkdir(parents=True, exist_ok=True)
        # Copy static web assets and press assets
        web_assets = ROOT / "website" / "assets"
        if web_assets.is_dir():
            for p in sorted(web_assets.rglob("*")):
                if p.is_file():
                    s.copy_asset(p, self.out / "assets" / p.relative_to(web_assets))
        press_assets = ROOT / "press" / "assets"
        if press_assets.is_dir():
            for p in sorted(press_assets.rglob("*")):
                if not p.is_file():
                    continue
                relp = p.relative_to(press_assets).as_posix()
                if relp.startswith("screenshots/"):
                    target = f"assets/img/{relp}"
                else:
                    target = f"assets/img/{relp}"
                s.copy_asset(p, self.out / target)
        # Paper PDFs, if built
        pdf_dir = ROOT / "docs" / "papers" / "pdf"
        if pdf_dir.is_dir():
            for p in sorted(pdf_dir.glob("*.pdf")):
                s.copy_asset(p, self.out / "assets" / "papers" / p.name)

        # Render content pages
        for route, page in sorted(s.pages.items()):
            if page.kind == "root" and page.src_rel == "README.md":
                continue  # home is custom
            if route in ("docs/", "blog/", "tutorials/", "comparisons/", "papers/", "examples/", "press/", "docs/launch/") and page.src_rel.endswith("README.md"):
                # root README pages handled by custom index builders below, except press/examples which include markdown
                pass
            s.render_page(page)
        self.render_home()
        self.render_indexes()
        self.render_press_and_examples()
        self.render_community_pages()
        self.render_downloads()
        self.render_papers_with_pdf_links()
        self.render_docs_pages()
        self.write_feeds()
        self.write_special_files()
        if s.missing_links and s.strict:
            seen = sorted({f"{src}: {url}" for src, url in s.missing_links})
            # Only fail on local markdown targets that remain missing on disk
            unresolved = []
            for item in seen:
                src, url = item.split(": ", 1)
                target = posixpath.normpath(posixpath.join(posixpath.dirname(src), url.split("#")[0]))
                if not (ROOT / target).exists():
                    unresolved.append(item)
            if unresolved:
                print("unresolved local links:", file=sys.stderr)
                for u in unresolved:
                    print("  ", u, file=sys.stderr)

    # ---- shared content card helpers -----------------------------------
    def page_card(self, route: str, target_route: str, title: str, summary: str,
                  meta: str = "", tags: list[str] | None = None) -> str:
        s = self.site
        href = s.rel_to(route, target_route)
        tag_html = "".join(f'<span class="tag">{html.escape(t)}</span>' for t in (tags or [])[:4])
        return f'''<article class="card">
  <h3><a href="{href}">{html.escape(title)}</a></h3>
  {f'<div class="card-meta">{html.escape(meta)}</div>' if meta else ''}
  <p>{html.escape(summary)}</p>
  {f'<div class="tags">{tag_html}</div>' if tag_html else ''}
</article>'''

    def write_page(self, route: str, title: str, description: str, content: str,
                   section: str = "", toc=None, body_class: str = "", page: Page | None = None) -> None:
        out_path = self.out / route / "index.html"
        html_doc = self.site.layout(page, title=title, description=description, content=content,
                                    route=route, section=section, toc=toc,
                                    body_class=body_class)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(html_doc)
        # register for sitemap / search
        if not hasattr(self, "extra_routes"):
            self.extra_routes = []
        self.extra_routes.append((route, title, description, page.date if page else DEFAULT_DATE,
                                  page.tags if page else []))

    # ---- home -----------------------------------------------------------
    def render_home(self) -> None:
        s = self.site
        rel = lambda p: s.rel_to("", p)
        latest_blog = sorted([p for p in s.pages.values() if p.kind == "blog"], key=lambda p: p.date, reverse=True)[:3]
        tutorials = sorted([p for p in s.pages.values() if p.kind == "tutorial"], key=lambda p: p.route)[:6]
        comparisons = sorted([p for p in s.pages.values() if p.kind == "comparison"], key=lambda p: p.route)[:4]
        blog_cards = "".join(self.page_card("", p.route, p.title, p.summary, p.date, p.tags) for p in latest_blog)
        tutorial_cards = "".join(self.page_card("", p.route, p.title, p.summary, "", p.tags) for p in tutorials)
        comparison_cards = "".join(self.page_card("", p.route, p.title, p.summary, "", p.tags) for p in comparisons)
        has_bench_chart = (self.out / "assets" / "img" / "benchmark-throughput.png").exists()
        bench_block = ""
        if has_bench_chart:
            bench_block = f'''<figure class="shot">
  <img src="{rel('assets/img/benchmark-throughput.png')}" alt="Measured static 1 KiB keep-alive throughput chart: Arremon vs nginx" loading="lazy">
  <figcaption>Real local measurements from <code>scripts/bench_compare.py</code>; raw data and caveats in the <a href="{rel('papers/benchmark-report/')}">benchmark report</a>.</figcaption>
</figure>'''
        else:
            bench_block = f'<p>Measured methodology, workloads and results live in <a href="{rel("docs/benchmarks/")}">Benchmarks</a>.</p>'
        content = f'''
<section class="hero">
  <div class="hero-inner">
    <div class="hero-copy">
      <div class="eyebrow">v{VERSION} · first release as Arremon</div>
      <h1>A compact C11 web server &amp; reverse proxy for modern protocols.</h1>
      <p class="lead">One small binary for HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS 1.2/1.3, static delivery, reverse proxy, FastCGI, WebSocket/SSE, API gateway, verified native modules, WebAssembly filters and zero-downtime reloads.</p>
      <div class="hero-cta">
        <a class="btn primary" href="{rel('downloads/')}">Download {VERSION}</a>
        <a class="btn" href="{rel('docs/')}">Read the docs</a>
        <a class="btn ghost" href="{REPO_URL}" rel="noopener">GitHub ↗</a>
      </div>
      <div class="hero-badges">
        <span class="pill">Apache-2.0</span><span class="pill">Linux · C11</span>
        <span class="pill">4 build variants</span><span class="pill">13 example bundles</span>
        <span class="pill">1,010 tests passing</span>
      </div>
    </div>
    <div class="hero-demo">
      <div class="terminal">
        <div class="terminal-bar"><span></span><span></span><span></span><em>terminal</em></div>
        <pre><code><span class="prompt">$</span> make
<span class="prompt">$</span> ./arremon --version
arremon {VERSION} (TLS: mbedTLS 3.6.5)
<span class="prompt">$</span> ./arremon arremon.conf
listening on 0.0.0.0:8080
<span class="prompt">$</span> ./arremon status
workers 1 · keep-alive · 200 OK</code></pre>
      </div>
      <img class="hero-shot" src="{rel('assets/img/screenshots/site-home.png')}" alt="Arremon documentation website" loading="lazy" onerror="this.style.display='none'">
    </div>
  </div>
</section>

<section class="section">
  <div class="section-inner">
    <div class="section-head"><h2>Built small, extended on purpose</h2>
    <p>Core protocol handling has no application runtime dependency. Optional logic loads only when configuration references it.</p></div>
    <div class="feature-grid">
      <article class="feature"><div class="feature-icon">⇄</div><h3>Modern protocol core</h3>
      <p>HTTP/1.1, HTTP/2 (h2/h2c, RFC 9218 priorities, RFC 8441 WebSocket), HTTP/3 over QUIC on capable OpenSSL builds, WebSocket, SSE and WebTransport draft-17.</p></article>
      <article class="feature"><div class="feature-icon">🔐</div><h3>TLS, PKI &amp; ACME</h3>
      <p>Vendored mbedTLS or system OpenSSL, OCSP stapling, automatic ACME HTTP-01, PKCS#11 external keys for market HSMs exposing PKCS#11 shared libraries, and ML-KEM/ML-DSA on supporting builds.</p></article>
      <article class="feature"><div class="feature-icon">↔</div><h3>Proxy &amp; app offload</h3>
      <p>Load-balanced HTTP(S) upstreams with health checks, response caching, FastCGI/SCGI/AJP/uWSGI, WebSocket/SSE streaming, streaming uploads and HTTP/2 upstreams.</p></article>
      <article class="feature"><div class="feature-icon">🛡</div><h3>API gateway &amp; guardrails</h3>
      <p>API keys, HMAC signing, rate limits, transforms, embedded WAF, ModSecurity/OWASP Coraza bridges, and the new <code>llm_guard</code> module for selected OWASP LLM01/LLM02 and MCP policy risks.</p></article>
      <article class="feature"><div class="feature-icon">🧩</div><h3>Native modules &amp; WASM</h3>
      <p>Append-only C ABI v1.14 with verified manifests and optional Ed25519 signatures; sandboxed WebAssembly filters with deny-by-default capabilities and an <code>extproc</code> sidecar bridge.</p></article>
      <article class="feature"><div class="feature-icon">⚡</div><h3>Operations built in</h3>
      <p>Supervising master, nonblocking workers, shared-memory control block, admin Unix socket, Prometheus metrics, JSON logs, graceful drain and all-worker staged zero-downtime reloads.</p></article>
    </div>
  </div>
</section>

<section class="section alt">
  <div class="section-inner">
    <div class="section-head"><h2>New in {VERSION}: LLM/MCP guardrail lab</h2>
    <p>The native <code>llm_guard</code> module and a deterministic 18-case lab compare direct, observe and enforce listeners.</p></div>
    <div class="split">
      <figure class="shot">
        <img src="{rel('assets/img/screenshots/llm-guard-dashboard.png')}" alt="Arremon LLM/MCP Guardrail Lab dashboard" loading="lazy">
        <figcaption>Deterministic mock OpenAI/MCP backend behind enforce, observe and direct Arremon listeners.</figcaption>
      </figure>
      <div>
        <ul class="check-list">
          <li><strong>OWASP LLM01</strong> — prompt injection patterns, hidden/bidi Unicode checks, base64-obfuscated payload detection and system-prompt extraction rules.</li>
          <li><strong>OWASP LLM02</strong> — secrets/PII detection with JSON-aware response redaction that keeps valid JSON.</li>
          <li><strong>MCP policy</strong> — method/tool allow/deny, header/body validation and JSON-RPC errors.</li>
          <li><strong>Operable</strong> — enforce/observe modes, custom regex rules, audit JSONL, Prometheus counters and <code>X-LLM-Guard-*</code> headers.</li>
        </ul>
        <p class="muted">Heuristic defense-in-depth, not a guaranteed classifier or complete MCP authorization layer.</p>
        <div class="hero-cta"><a class="btn primary" href="{rel('tutorials/llm-mcp-guardrail/')}">Guardrail tutorial</a>
        <a class="btn" href="{rel('assets/img/guardrail-architecture.svg')}">Architecture diagram</a></div>
      </div>
    </div>
  </div>
</section>

<section class="section">
  <div class="section-inner">
    <div class="section-head"><h2>Quick start</h2><p>Build from source, run the default static site, or launch the guardrail lab.</p></div>
    <div class="code-cols">
      <div><h3>1 · Build &amp; run</h3>
      <pre><code>make -j"$(nproc)"        # core binary ./arremon
make -j"$(nproc)" modules
./arremon -t arremon.conf
./arremon arremon.conf   # http://localhost:8080</code></pre></div>
      <div><h3>2 · Docker / Compose</h3>
      <pre><code>docker build -t arremon .
docker run --rm -p 8080:8080 --read-only \\
  --tmpfs /tmp arremon:latest

# or the full module image
docker compose -f docker-compose.full.yml up --build</code></pre></div>
      <div><h3>3 · LLM/MCP guardrail lab</h3>
      <pre><code>sh examples/llm-guard/scripts/start.sh
# enforce  http://localhost:8100
# observe  http://localhost:8101
# direct   http://localhost:8102
sh examples/llm-guard/scripts/probe.sh</code></pre></div>
    </div>
    <p class="center"><a class="btn" href="{rel('tutorials/static-site-vps/')}">Static site on a VPS</a>
    <a class="btn" href="{rel('tutorials/docker-compose/')}">Docker guide</a>
    <a class="btn" href="{rel('tutorials/reverse-proxy-node-python-ruby-php/')}">Reverse proxy</a>
    <a class="btn" href="{rel('tutorials/nginx-migration-cheatsheet/')}">From nginx</a></p>
  </div>
</section>

<section class="section alt">
  <div class="section-inner">
    <div class="section-head"><h2>Architecture</h2><p>Supervising master, nonblocking workers, shared-memory control and optional extensions.</p></div>
    <figure class="shot wide">
      <img src="{rel('assets/img/architecture.svg')}" alt="Arremon process model and request pipeline diagram" loading="lazy">
      <figcaption>Process model and request pipeline. See <a href="{rel('docs/architecture/')}">Architecture</a> for details.</figcaption>
    </figure>
  </div>
</section>

<section class="section">
  <div class="section-inner">
    <div class="section-head"><h2>Measured, not marketed</h2><p>Reproducible local benchmarks with raw data, methodology and explicit limitations.</p></div>
    <div class="split">
      {bench_block}
      <div>
        <h3>Benchmarks and reports</h3>
        <ul class="link-list">
          <li><a href="{rel('docs/benchmarks/')}">Benchmarks methodology &amp; workloads</a></li>
          <li><a href="{rel('papers/benchmark-report/')}">Benchmark report (0.8.1, measured on this host)</a></li>
          <li><a href="{rel('papers/whitepaper/')}">Technical whitepaper</a></li>
          <li><a href="{rel('papers/security-whitepaper/')}">Security whitepaper</a></li>
          <li><a href="{rel('papers/abi-wasm-paper/')}">Native ABI + WASM extension paper</a></li>
        </ul>
      </div>
    </div>
  </div>
</section>

<section class="section alt">
  <div class="section-inner">
    <div class="section-head"><h2>Guides &amp; tutorials</h2><p>Tested, linked to runnable examples in the repository.</p></div>
    <div class="card-grid">{tutorial_cards}</div>
    <p class="center"><a class="btn" href="{rel('tutorials/')}">All tutorials →</a></p>
  </div>
</section>

<section class="section">
  <div class="section-inner">
    <div class="section-head"><h2>Honest comparisons</h2><p>Where Arremon fits — and where mature projects are the better choice.</p></div>
    <div class="card-grid">{comparison_cards}</div>
    <p class="center"><a class="btn" href="{rel('comparisons/')}">All comparisons →</a></p>
  </div>
</section>

<section class="section alt">
  <div class="section-inner">
    <div class="section-head"><h2>From the blog</h2><p>Engineering notes on protocols, security, modules and operations.</p></div>
    <div class="card-grid">{blog_cards}</div>
    <p class="center"><a class="btn" href="{rel('blog/')}">All posts →</a></p>
  </div>
</section>

<section class="section">
  <div class="section-inner">
    <div class="section-head"><h2>Distribute &amp; deploy</h2><p>Release archives, Debian/RPM packages, Docker images, packaging recipes and verified checksums.</p></div>
    <div class="feature-grid three">
      <article class="feature"><h3>Releases</h3><p>4 binary variants (vendored mbedTLS + OpenSSL builds), 13 example bundles, 4 packages and SHA-256 checksums on GitHub.</p><a class="btn" href="{rel('downloads/')}">Download {VERSION}</a></article>
      <article class="feature"><h3>Containers</h3><p>Minimal, full-module and llm-guard images with multi-stage builds, non-root UID 10001 and read-only friendly defaults.</p><a class="btn" href="{rel('docs/docker/')}">Docker guide</a></article>
      <article class="feature"><h3>Packaging</h3><p>Homebrew, AUR, Alpine, Nix, Snap/Flatpak recipes plus local apt/yum repo builders and release verification scripts.</p><a class="btn" href="{rel('docs/testing/')}">Verify release</a></article>
    </div>
  </div>
</section>
'''
        self.write_page("", "Arremon — compact C11 web server & reverse proxy",
                        SITE_DESCRIPTION, content, section="home", body_class="home")
        self.site.pages[""] = Page(src_rel="README.md", route="", output=self.out / "index.html",
                                   title="Arremon", summary=SITE_DESCRIPTION, date=DEFAULT_DATE,
                                   tags=[], section="home", kind="home")

    # ---- indexes --------------------------------------------------------
    def render_indexes(self) -> None:
        s = self.site
        # Docs index
        doc_pages = [p for p in s.pages.values() if p.kind == "doc"]
        groups = [
            ("Start here", ["POSITIONING", "ARCHITECTURE", "CONFIG", "MODULES", "DOCKER"]),
            ("Protocols, security & PKI", ["ABI", "WASM", "ACME", "OPERATIONS", "SECURITY-REPORTING"]),
            ("Testing & performance", ["TESTING", "BENCHMARKS", "COVERAGE"]),
            ("Project & community", ["BRAND", "COMMUNITY", "GOOD_FIRST_ISSUES", "MIGRATION-MINNOW",
                                       "COMPARISONS", "LAUNCH-ANALYTICS"]),
        ]
        by_stem = {Path(p.src_rel).stem: p for p in doc_pages}
        used = set()
        groups_html = ""
        for gname, stems in groups:
            cards = []
            for st in stems:
                p = by_stem.get(st)
                if p:
                    used.add(st)
                    cards.append(self.page_card("docs/", p.route, p.title, p.summary, "", p.tags))
            if cards:
                groups_html += f'<section class="section tight"><h2>{html.escape(gname)}</h2><div class="card-grid">{"".join(cards)}</div></section>'
        rest = [p for st, p in sorted(by_stem.items()) if st not in used]
        if rest:
            groups_html += ('<section class="section tight"><h2>More guides</h2><div class="card-grid">' +
                            "".join(self.page_card("docs/", p.route, p.title, p.summary) for p in rest) + "</div></section>")
        launch_pages = sorted([p for p in s.pages.values() if p.kind == "launch"], key=lambda p: p.route)
        content = f'''<div class="page-head"><div class="breadcrumbs"><a href="{self.rel('docs/', '')}">Home</a> / Docs</div>
<h1>Documentation</h1><p class="lead">Reference, operations, modules, security and project guides for Arremon {VERSION}.</p></div>
<div class="section-inner">{groups_html}
<section class="section tight"><h2>Content collections</h2><div class="card-grid">
{self.page_card("docs/", "tutorials/", "Tutorials", "12 tested cookbook guides: static sites, reverse proxy, Docker, TLS/ACME, PKCS#11, WAF, WebSocket/SSE/HTTP3, WASM and more.")}
{self.page_card("docs/", "comparisons/", "Comparisons", "Honest feature comparisons with nginx, Caddy, HAProxy, Envoy/Traefik and migration guidance.")}
{self.page_card("docs/", "papers/", "Papers & reports", "Technical whitepaper, security whitepaper, ABI/WASM paper, benchmark report and artifact appendix.")}
{self.page_card("docs/", "examples/", "Examples", "22 runnable local projects from core-only static serving to WAF, HSM, WASM and LLM guardrails.")}
</div></section>
<section class="section tight"><h2>Launch playbooks</h2><div class="card-grid">
{''.join(self.page_card("docs/", p.route, p.title, p.summary) for p in launch_pages)}
</div></section>
</div>'''
        self.write_page("docs/", "Documentation", "Arremon documentation index: configuration, architecture, modules, operations, security, testing and benchmarks.", content, section="docs")
        # docs/launch index
        launch_html = f'''<div class="page-head"><div class="breadcrumbs"><a href="{self.rel('docs/launch/', '')}">Home</a> / <a href="{self.rel('docs/launch/', 'docs/')}">Docs</a> / Launch playbooks</div>
<h1>Launch Playbooks</h1><p class="lead">Prepared launch and owner-handoff materials. External posting requires owner accounts and judgment; nothing here is auto-posted.</p></div>
<div class="section-inner"><div class="card-grid">{''.join(self.page_card("docs/launch/", p.route, p.title, p.summary) for p in launch_pages)}</div></div>'''
        self.write_page("docs/launch/", "Launch playbooks", "Arremon launch planning and owner handoff materials.", launch_html, section="docs")

        # Blog index
        posts = sorted([p for p in s.pages.values() if p.kind == "blog"], key=lambda p: (p.date, p.title), reverse=True)
        content = f'''<div class="page-head"><h1>Blog</h1><p class="lead">Engineering notes, release context and deep dives from the Arremon project.</p>
<p><a class="btn" href="{self.rel('blog/', 'feed.xml')}">Atom feed</a></p></div>
<div class="section-inner"><div class="card-grid">{''.join(self.page_card("blog/", p.route, p.title, p.summary, p.date, p.tags) for p in posts)}</div></div>'''
        self.write_page("blog/", "Blog", "Arremon engineering blog: releases, architecture, security, modules and benchmarks.", content, section="blog")

        # Tutorials index
        tuts = sorted([p for p in s.pages.values() if p.kind == "tutorial"], key=lambda p: p.route)
        content = f'''<div class="page-head"><h1>Tutorials</h1><p class="lead">Cookbook guides tied to tested examples and reproducible commands.</p></div>
<div class="section-inner"><div class="card-grid">{''.join(self.page_card("tutorials/", p.route, p.title, p.summary, "", p.tags) for p in tuts)}</div></div>'''
        self.write_page("tutorials/", "Tutorials", "Arremon tutorials: static sites, reverse proxy, Docker, TLS/ACME, HSM, WAF, WASM, LLM guardrails.", content, section="tutorials")

        # Comparisons index
        comps = sorted([p for p in s.pages.values() if p.kind == "comparison"], key=lambda p: p.route)
        content = f'''<div class="page-head"><h1>Comparisons &amp; migration</h1><p class="lead">Engineering guidance, not marketing: overlap, differences and when another project is a better fit.</p></div>
<div class="section-inner"><div class="card-grid">{''.join(self.page_card("comparisons/", p.route, p.title, p.summary, "", p.tags) for p in comps)}</div>
<p class="center"><a class="btn" href="{self.rel('comparisons/', 'docs/comparisons/')}">Comparison overview</a>
<a class="btn" href="{self.rel('comparisons/', 'comparisons/when-not-to-use-arremon/')}">When not to use Arremon</a></p></div>'''
        self.write_page("comparisons/", "Comparisons", "Compare Arremon with nginx, Caddy, HAProxy, Envoy and Traefik, and plan migrations.", content, section="comparisons")

        # Papers index
        papers = sorted([p for p in s.pages.values() if p.kind == "paper"], key=lambda p: p.route)
        content = f'''<div class="page-head"><h1>Papers &amp; reports</h1><p class="lead">Technical reports with methodology, measurements, limitations and reproducibility notes.</p></div>
<div class="section-inner"><div class="card-grid">{''.join(self.page_card("papers/", p.route, p.title, p.summary, p.date, p.tags) for p in papers)}</div></div>'''
        self.write_page("papers/", "Papers & reports", "Arremon whitepaper, security whitepaper, ABI/WASM paper and benchmark report.", content, section="papers")

    # ---- press / examples with README content ---------------------------
    def render_press_and_examples(self) -> None:
        s = self.site
        # Press landing
        press_readme = s.pages.get("press/")
        press_pages = sorted([p for p in s.pages.values() if p.kind == "press" and p.route != "press/"], key=lambda p: p.route)
        body = press_readme.content_html if press_readme else "<h1>Press Kit</h1>"
        rel = lambda t: s.rel_to("press/", t)
        gallery = f'''<div class="section-inner">
<section class="section tight"><h2>Brand assets</h2>
<div class="asset-grid">
  <figure class="asset-card"><img src="{rel('assets/img/logo-wordmark-dark.svg')}" alt="Arremon wordmark for dark backgrounds" /><figcaption>logo-wordmark-dark.svg</figcaption></figure>
  <figure class="asset-card light"><img src="{rel('assets/img/logo-wordmark.svg')}" alt="Arremon wordmark for light backgrounds" /><figcaption>logo-wordmark.svg</figcaption></figure>
  <figure class="asset-card"><img src="{rel('assets/img/logo-mark-dark.svg')}" alt="Arremon mark" style="max-height:120px" /><figcaption>logo-mark-dark.svg</figcaption></figure>
  <figure class="asset-card"><img src="{rel('assets/img/social-preview.png')}" alt="Arremon social preview card" /><figcaption>social-preview.png (1280×640)</figcaption></figure>
</div>
<p class="center"><a class="btn" href="{rel('assets/img/logo-mark.svg')}">logo-mark.svg</a>
<a class="btn" href="{rel('assets/img/logo-mark-dark.svg')}">logo-mark-dark.svg</a>
<a class="btn" href="{rel('assets/img/logo-wordmark.svg')}">logo-wordmark.svg</a>
<a class="btn" href="{rel('assets/img/logo-wordmark-dark.svg')}">logo-wordmark-dark.svg</a>
<a class="btn" href="{rel('assets/img/icon-512.png')}">icon-512.png</a>
<a class="btn" href="{rel('assets/img/favicon.ico')}">favicon.ico</a>
<a class="btn" href="{rel('assets/img/architecture.svg')}">architecture.svg</a>
<a class="btn" href="{rel('assets/img/guardrail-architecture.svg')}">guardrail-architecture.svg</a>
<a class="btn" href="{rel('assets/img/demo.gif')}">demo.gif</a>
<a class="btn" href="{rel('assets/img/social-preview.png')}">social-preview.png</a></p>
<p class="muted center">Assets are generated deterministically by <code>scripts/build_press_assets.py</code>; screenshots are captured from local Arremon examples by <code>scripts/capture_screenshots.sh</code>.</p>
</section>
<section class="section tight"><h2>Press materials</h2><div class="card-grid">
{''.join(self.page_card("press/", p.route, p.title, p.summary) for p in press_pages)}</div></section>
<section class="section tight"><h2>Screenshots &amp; demo</h2>
<figure class="shot wide"><img src="{rel('assets/img/demo.gif')}" alt="Arremon demo GIF cycling through the website and LLM guardrail lab" loading="lazy"></figure>
<div class="shot-grid">
  <figure class="shot"><img src="{rel('assets/img/screenshots/site-home.png')}" alt="Arremon website home page" loading="lazy"></figure>
  <figure class="shot"><img src="{rel('assets/img/screenshots/llm-guard-dashboard.png')}" alt="LLM/MCP guardrail lab dashboard" loading="lazy"></figure>
  <figure class="shot"><img src="{rel('assets/img/screenshots/llm-guard-blocked.png')}" alt="Blocked prompt injection request in enforce mode" loading="lazy"></figure>
</div>
</section></div>'''
        content = f'<div class="page-head"><h1>Press Kit</h1><p class="lead">Factual boilerplate, brand assets and screenshots for writing about Arremon {VERSION}.</p></div>' + body + gallery
        self.write_page("press/", "Press kit", "Arremon press kit: boilerplate, fact sheet, brand guide, logos and screenshots.", content, section="press", page=press_readme)

        # Examples index
        ex_readme = s.pages.get("examples/")
        examples = sorted([p for p in s.pages.values() if p.kind == "example"], key=lambda p: p.route)
        body = ex_readme.content_html if ex_readme else "<h1>Examples</h1>"
        cards = "".join(self.page_card("examples/", p.route, p.title, p.summary, "", p.tags) for p in examples)
        content = (f'<div class="page-head"><h1>Examples</h1><p class="lead">22 self-contained local projects with start/stop scripts and automated probes.</p></div>'
                   f'<div class="section-inner"><div class="markdown-body">{body}</div>'
                   f'<section class="section tight"><h2>Example projects</h2><div class="card-grid">{cards}</div></section></div>')
        self.write_page("examples/", "Examples", "Runnable Arremon examples: static server, modules, WAF, PKCS#11, WASM, gateway and LLM/MCP guardrail.", content, section="examples", page=ex_readme)

        # Individual press pages
        for p in press_pages:
            content = self.wrap_content(p)
            self.write_page(p.route, p.title, p.summary or p.title, content,
                            section="press", toc=p.headings, page=p)

        # Example pages with extra link to repo
        for p in examples + [x for x in (ex_readme,) if x]:
            if p.route == "examples/" or not p.route.startswith("examples/"):
                continue
            extra = f'<p><a class="btn" href="{REPO_URL}/tree/main/examples/{p.route.rstrip("/").split("/")[-1]}">Example source on GitHub ↗</a></p>'
            content = self.wrap_content(p, extra)
            self.write_page(p.route, p.title, p.summary or p.title, content, section="examples", toc=p.headings, page=p)

    def wrap_content(self, p: Page, extra: str = "", prefix: str = "", kind_label: str = "") -> str:
        rel = lambda t: self.site.rel_to(p.route, t)
        crumbs = [f'<a href="{rel("")}">Home</a>']
        section_route = {
            "blog": "blog/", "tutorial": "tutorials/", "comparison": "comparisons/", "paper": "papers/",
            "doc": "docs/", "example": "examples/", "press": "press/", "launch": "docs/launch/",
        }.get(p.kind, "docs/")
        section_name = {"blog": "Blog", "tutorial": "Tutorials", "comparison": "Comparisons",
                        "paper": "Papers", "doc": "Docs", "example": "Examples", "press": "Press",
                        "launch": "Launch"}.get(p.kind, "Docs")
        crumbs.append(f'<a href="{rel(section_route)}">{section_name}</a>')
        crumbs.append(f'<span>{html.escape(p.title)}</span>')
        meta_bits = []
        if p.date and p.kind in ("blog", "paper"):
            meta_bits.append(f'<time datetime="{html.escape(p.date)}">{html.escape(p.date)}</time>')
        if p.tags:
            meta_bits.append(" ".join(f'<span class="tag">{html.escape(t)}</span>' for t in p.tags))
        meta_html = f'<div class="article-meta">{" · ".join(meta_bits)}</div>' if meta_bits else ""
        body_cls = "markdown-body"
        return f'''<div class="content-page">
<div class="breadcrumbs">{'<span class="sep">/</span>'.join(crumbs)}</div>
{meta_html}
<div class="{body_cls}">
{p.content_html}
{extra}
</div>
</div>'''

    def render_docs_pages(self) -> None:
        s = self.site
        for p in s.pages.values():
            if p.kind in ("doc", "launch"):
                content = self.wrap_content(p)
                self.write_page(p.route, p.title, p.summary or p.title, content,
                                section="docs", toc=p.headings, page=p)
            elif p.kind in ("blog", "tutorial", "comparison", "paper"):
                content = self.wrap_content(p)
                self.write_page(p.route, p.title, p.summary or p.title, content,
                                section={"tutorial": "tutorials", "comparison": "comparisons",
                                         "blog": "blog", "paper": "papers"}[p.kind],
                                toc=p.headings, page=p)

    def render_papers_with_pdf_links(self) -> None:
        # Rebuild paper pages to include PDF/HTML export links when files exist
        s = self.site
        for p in list(s.pages.values()):
            if p.kind != "paper":
                continue
            stem = Path(p.src_rel).stem
            pdf = self.out / "assets" / "papers" / f"{stem}.pdf"
            links = []
            if pdf.exists():
                links.append(f'<a class="btn" href="{s.rel_to(p.route, f"assets/papers/{stem}.pdf")}">PDF</a>')
            if links:
                extra = f'<p class="download-row">{"".join(links)}</p>'
                content = self.wrap_content(p, extra)
                self.write_page(p.route, p.title, p.summary or p.title, content,
                                section="papers", toc=p.headings, page=p)

    def render_community_pages(self) -> None:
        s = self.site
        # Render root policy markdown routes
        for p in s.pages.values():
            if p.kind == "root" and p.src_rel != "README.md":
                content = self.wrap_content(p)
                sec = "community" if p.route.startswith("community/") else "home"
                self.write_page(p.route, p.title, p.summary or p.title, content,
                                section=sec, toc=p.headings, page=p)
        # Community landing
        rel = lambda t: s.rel_to("community/", t)
        cards = [
            ("Contributing", "community/contributing/", "Build/test setup, code style, PR expectations and ABI rules."),
            ("Code of Conduct", "community/code-of-conduct/", "Contributor Covenant 2.1 expectations and enforcement."),
            ("Support", "community/support/", "Where to ask questions, report bugs and reach security reporting."),
            ("Governance", "community/governance/", "How decisions, releases and maintainership work."),
            ("Maintainers", "community/maintainers/", "Current maintainer and areas of ownership."),
            ("Roadmap", "roadmap/", "Honest near- and medium-term priorities and non-goals."),
            ("Good first issues", "docs/good-first-issues/", "14 concrete starter tasks for new contributors."),
            ("Security policy", "security/", "Supported versions and private vulnerability reporting."),
            ("Community guide", "docs/community/", "Contribution paths, triage labels and release cadence."),
            ("Trademarks", "community/trademarks/", "Arremon name and logo usage guidelines."),
        ]
        grid = "".join(f'<article class="card"><h3><a href="{rel(r)}">{html.escape(t)}</a></h3><p>{html.escape(d)}</p></article>' for t, r, d in cards)
        content = f'''<div class="page-head"><h1>Community</h1><p class="lead">Arremon is maintained in public on GitHub. Contributions of code, docs, tests, examples and benchmarks are welcome.</p></div>
<div class="section-inner"><div class="card-grid">{grid}</div>
<section class="section tight"><h2>Get started</h2>
<div class="code-cols">
<div><h3>Report a bug</h3><p>Use the bug report template with version, TLS backend, platform and a minimal reproduction. Never include secrets or vulnerability details.</p><p><a class="btn" href="{REPO_URL}/issues/new/choose">Open an issue ↗</a></p></div>
<div><h3>Contribute code</h3><p>Fork, create a focused branch, add tests/docs, run <code>make test</code> and open a PR describing environment and verification.</p><p><a class="btn" href="{rel('community/contributing/')}">Contributing guide</a></p></div>
<div><h3>Report security</h3><p>Use GitHub private vulnerability reporting; do not open a public issue for suspected vulnerabilities.</p><p><a class="btn" href="{rel('security/')}">Security policy</a></p></div>
</div></section></div>'''
        self.write_page("community/", "Community", "Arremon community: contribute, report bugs, governance, support and security.", content, section="community")

    def render_downloads(self) -> None:
        rel0 = lambda t: self.site.rel_to("downloads/", t)
        variants = [
            ("Linux x86_64 · static mbedTLS 3.6.5", "arremon-0.8.1-linux-x86_64-mbedtls-3.6.5-static.zip", "Recommended default. Self-contained mbedTLS build, no runtime TLS library dependency."),
            ("Linux x86_64 · OpenSSL 3.0.13 dynamic", "arremon-0.8.1-linux-x86_64-openssl-3.0.13-dynamic.zip", "Links system OpenSSL 3.x libraries."),
            ("Linux x86_64 · OpenSSL 4.1.1 dynamic", "arremon-0.8.1-linux-x86_64-openssl-4.1.1-dynamic.zip", "OpenSSL 4.1.1 shared libraries; supports newer PQ/QUIC/ECH features where available."),
            ("Linux x86_64 · OpenSSL 4.1.1 zlib dynamic", "arremon-0.8.1-linux-x86_64-openssl-4.1.1-zlib-dynamic.zip", "OpenSSL 4.1.1 plus zlib for dynamic gzip."),
        ]
        bundles = [
            "static-site", "core-only", "modular-static", "llm-guard", "embedded-waf",
            "third-party-waf", "pkcs11-hsm", "tls-pq-demo", "dict-delta-demo",
            "zero-downtime-reload", "web-app", "api-gateway", "reverse-proxy",
        ]
        pkgs = [
            ("arremon_0.8.1_amd64.deb", "Debian/Ubuntu full package"),
            ("arremon-minimal_0.8.1_amd64.deb", "Debian/Ubuntu minimal package"),
            ("arremon-0.8.1-1.x86_64.rpm", "RPM full package"),
            ("arremon-minimal-0.8.1-1.x86_64.rpm", "RPM minimal package"),
        ]
        vrows = "".join(f'<tr><td><strong>{html.escape(label)}</strong><br><span class="muted">{html.escape(desc)}</span></td>'
                        f'<td><a href="{RELEASE_DOWNLOAD}/{name}">{name}</a></td></tr>' for label, name, desc in variants)
        brows = "".join(f'<tr><td><a href="{RELEASE_DOWNLOAD}/arremon-0.8.1-{b}-linux-x86_64.zip">arremon-0.8.1-{b}-linux-x86_64.zip</a></td></tr>' for b in bundles)
        prows = "".join(f'<tr><td><a href="{RELEASE_DOWNLOAD}/{n}">{n}</a></td><td>{html.escape(d)}</td></tr>' for n, d in pkgs)
        content = f'''<div class="page-head"><h1>Downloads</h1><p class="lead">Arremon 0.8.1 release assets, verified against <code>SHA256SUMS</code>. Tagged source archive is on GitHub.</p>
<p><a class="btn primary" href="{RELEASE_URL}">GitHub Release v{VERSION} ↗</a>
<a class="btn" href="{RELEASE_DOWNLOAD}/SHA256SUMS">SHA256SUMS</a>
<a class="btn" href="{RELEASE_DOWNLOAD}/arremon-0.8.1-SBOM.json">Combined SBOM (CycloneDX)</a>
<a class="btn" href="{RELEASE_DOWNLOAD}/arremon-0.8.1-SBOM.json.sha256">SBOM SHA-256</a></p></div>
<div class="section-inner">
<section class="section tight"><h2>Binary variants</h2><div class="table-wrap"><table>
<thead><tr><th>Variant</th><th>Asset</th></tr></thead><tbody>{vrows}</tbody></table></div>
<p class="muted">All variants target Linux x86_64 in this release. Each archive includes the binary, default config, README, LICENSE and SBOM.</p></section>
<section class="section tight"><h2>Example &amp; deployment bundles (13)</h2><div class="table-wrap"><table>
<thead><tr><th>Bundle</th></tr></thead><tbody>{brows}</tbody></table></div></section>
<section class="section tight"><h2>Debian / RPM packages (4)</h2><div class="table-wrap"><table>
<thead><tr><th>Package</th><th>Description</th></tr></thead><tbody>{prows}</tbody></table></div></section>
<section class="section tight"><h2>Install with Docker</h2>
<pre><code>docker build -t arremon:{VERSION} .
docker run --rm -p 8080:8080 --read-only --tmpfs /tmp arremon:{VERSION}

# or pull the published GHCR image once workflows have run
docker pull ghcr.io/sean-khorasani/arremon:{VERSION}</code></pre>
<p><a class="btn" href="{rel0('docs/docker/')}">Docker guide</a>
<a class="btn" href="{rel0('docs/testing/')}">Verify a release</a>
<a class="btn" href="{REPO_URL}/blob/main/CHANGELOG.md">Changelog</a></p></section>
<section class="section tight"><h2>Packaging recipes</h2>
<p>Homebrew, AUR, Alpine, Nix flake, Snap and Flatpak recipes live in <code>packaging/</code> in the repository. The apt/yum repository builders and release verification tools are in <code>scripts/</code>. Recipes are provided for review and local validation; only GitHub release assets and the repository's build scripts are published by the project today.</p>
<pre><code># verify checksums after downloading all assets into one directory
sha256sum -c SHA256SUMS

# local apt repository from release packages
sh scripts/build_apt_repo.sh release/linux-x86_64/packages

# unified release validation
sh scripts/verify_release.sh release</code></pre></section>
</div>'''
        self.write_page("downloads/", f"Download Arremon {VERSION}", "Download Arremon 0.8.1 binaries, example bundles, Debian/RPM packages, SBOM and checksums.", content, section="downloads")

    # ---- feed, sitemap, search, robots, manifest ------------------------
    def write_feeds(self) -> None:
        s = self.site
        pages = list(s.pages.values())
        if hasattr(self, "extra_routes"):
            extra_routes = {(r, t) for r, t, *_ in self.extra_routes}
        else:
            extra_routes = set()
        # Site map rows: custom pages + page routes
        routes: dict[str, tuple[str, str, str]] = {}
        for p in pages:
            if p.route == "":
                routes[""] = ("Arremon — compact C11 web server & reverse proxy", SITE_DESCRIPTION, p.date)
            else:
                routes[p.route] = (p.title, p.summary, p.date)
        # custom pages not backed by Page
        custom = {
            "docs/": ("Documentation", "Arremon documentation index."),
            "docs/launch/": ("Launch playbooks", "Arremon launch planning and owner handoff materials."),
            "blog/": ("Blog", "Arremon engineering blog."),
            "tutorials/": ("Tutorials", "Arremon cookbook tutorials."),
            "comparisons/": ("Comparisons", "Arremon comparisons and migration guides."),
            "papers/": ("Papers & reports", "Arremon technical papers and reports."),
            "examples/": ("Examples", "Runnable Arremon examples."),
            "press/": ("Press kit", "Arremon press kit and brand assets."),
            "community/": ("Community", "Arremon community and contribution guide."),
            "downloads/": (f"Download Arremon {VERSION}", "Release downloads, packages and checksums."),
        }
        for r, (t, d) in custom.items():
            routes.setdefault(r, (t, d, DEFAULT_DATE))
        # Ensure page-backed route metadata aligns with generated pages
        for p in pages:
            if p.route in ("examples/", "press/") or p.kind in ("root", "doc", "blog", "tutorial", "comparison", "paper", "example", "launch", "press"):
                routes[p.route] = (p.title, p.summary, p.date)

        # sitemap
        urls = []
        for r in sorted(routes):
            loc = BASE_URL + r
            lastmod = routes[r][2] if re.match(r"^\d{4}-\d{2}-\d{2}", routes[r][2] or "") else DEFAULT_DATE
            urls.append(f"  <url><loc>{html.escape(loc)}</loc><lastmod>{html.escape(lastmod)}</lastmod></url>")
        sitemap = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                   '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
                   "\n".join(urls) + "\n</urlset>\n")
        s.write("sitemap.xml", sitemap)
        s.write("robots.txt", f"User-agent: *\nAllow: /\nSitemap: {BASE_URL}sitemap.xml\n")

        # Atom feed (blog posts, plus papers if no blog)
        posts = sorted([p for p in pages if p.kind == "blog"], key=lambda p: (p.date, p.title), reverse=True)
        updated = (max((p.date for p in posts), default=DEFAULT_DATE))
        entries = []
        for p in posts[:30]:
            link = BASE_URL + p.route
            summary = html.escape(p.summary or p.title)
            entries.append(f'''  <entry>
    <title>{html.escape(p.title)}</title>
    <link href="{html.escape(link)}" rel="alternate" type="text/html"/>
    <id>{html.escape(link)}</id>
    <updated>{html.escape(p.date)}T00:00:00Z</updated>
    <published>{html.escape(p.date)}T00:00:00Z</published>
    <author><name>Arremon contributors</name></author>
    <summary type="html">{summary}</summary>
  </entry>''')
        feed = f'''<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Arremon Blog</title>
  <subtitle>Engineering notes from the Arremon project</subtitle>
  <link href="{BASE_URL}feed.xml" rel="self" type="application/atom+xml"/>
  <link href="{BASE_URL}blog/" rel="alternate" type="text/html"/>
  <id>{BASE_URL}</id>
  <updated>{updated}T00:00:00Z</updated>
  <author><name>Arremon contributors</name></author>
{chr(10).join(entries)}
</feed>
'''
        s.write("feed.xml", feed)

        # search-index.json
        entries_json = []
        for r in sorted(routes):
            page = s.pages.get(r)
            title, summary, _ = routes[r]
            text = ""
            if page:
                # strip markdown to plain text, trim
                raw = page.markdown
                raw = re.sub(r"```.*?```", " ", raw, flags=re.S)
                raw = re.sub(r"!\[[^\]]*\]\([^)]*\)", " ", raw)
                raw = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", raw)
                raw = re.sub(r"[#>*_`|~-]", " ", raw)
                raw = re.sub(r"\s+", " ", raw).strip()
                text = raw[:6000]
            entries_json.append({
                "title": title,
                "url": r,
                "section": page.kind if page else "page",
                "summary": summary,
                "tags": page.tags if page else [],
                "text": text,
            })
        s.write("search-index.json", json.dumps(entries_json, ensure_ascii=False, separators=(",", ":")))

        # web manifest
        manifest = {
            "name": "Arremon",
            "short_name": "Arremon",
            "description": SITE_DESCRIPTION,
            "start_url": "./",
            "display": "standalone",
            "background_color": "#0b1020",
            "theme_color": "#0b1020",
            "icons": [
                {"src": "assets/img/icon-192.png", "sizes": "192x192", "type": "image/png"},
                {"src": "assets/img/icon-512.png", "sizes": "512x512", "type": "image/png"},
            ],
        }
        s.write("site.webmanifest", json.dumps(manifest, indent=2) + "\n")

    def write_special_files(self) -> None:
        # .nojekyll for GitHub Pages so files starting with underscore are served
        self.site.write(".nojekyll", "")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="output directory (default website/dist)")
    ap.add_argument("--strict", action="store_true", help="fail on unresolved local links/missing required outputs")
    args = ap.parse_args()
    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    if out.exists():
        shutil.rmtree(out)
    builder = Builder(out, strict=args.strict)
    builder.run()
    required = ["index.html", "docs/index.html", "blog/index.html", "tutorials/index.html",
                "comparisons/index.html", "papers/index.html", "examples/index.html",
                "press/index.html", "downloads/index.html", "community/index.html",
                "security/index.html", "roadmap/index.html", "sitemap.xml", "robots.txt",
                "feed.xml", "search-index.json", "site.webmanifest", "assets/site.css",
                "assets/site.js", "assets/img/social-preview.png"]
    missing = [r for r in required if not (out / r).exists()]
    pages = len(list(out.rglob("index.html")))
    print(f"built website: {pages} pages -> {out}")
    if missing:
        print("missing required outputs: " + ", ".join(missing), file=sys.stderr)
        return 1
    if args.strict and builder.site.missing_links:
        unresolved = []
        for src, url in sorted(set(builder.site.missing_links)):
            target = posixpath.normpath(posixpath.join(posixpath.dirname(src), url.split("#")[0]))
            if not (ROOT / target).exists():
                unresolved.append(f"{src} -> {url}")
        if unresolved:
            print("unresolved local markdown links in strict mode:", file=sys.stderr)
            for u in unresolved:
                print("  ", u, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
