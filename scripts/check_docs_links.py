#!/usr/bin/env python3
"""Validate local links/anchors in repository Markdown files.

Checks README, docs/, press/, examples/, and top-level policy Markdown files.
External URLs are not fetched. Fenced code blocks and inline code spans are
ignored. Usage: python3 scripts/check_docs_links.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "local", "old", "release", "build", "website", "node_modules",
             "__pycache__", ".venv", "third-party", "test"}
TARGETS: list[Path] = []


def collect() -> list[Path]:
    out: list[Path] = []
    for name in ("README.md", "SECURITY.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md",
                 "SUPPORT.md", "GOVERNANCE.md", "MAINTAINERS.md", "ROADMAP.md",
                 "TRADEMARKS.md", "CHANGELOG.md"):
        p = ROOT / name
        if p.is_file():
            out.append(p)
    for top in ("docs", "press"):
        for p in sorted((ROOT / top).rglob("*.md")):
            if any(part in SKIP_DIRS for part in p.relative_to(ROOT).parts):
                continue
            out.append(p)
    ex = ROOT / "examples"
    if ex.is_dir():
        for p in sorted(ex.glob("*/README.md")):
            out.append(p)
        if (ex / "README.md").is_file():
            out.append(ex / "README.md")
    return out


def strip_code(text: str) -> str:
    # remove fenced code blocks
    text = re.sub(r"^```.*?^```\s*$", "", text, flags=re.S | re.M)
    text = re.sub(r"^~~~.*?^~~~\s*$", "", text, flags=re.S | re.M)
    # remove inline code spans
    text = re.sub(r"`+[^`\n]*`+", "", text)
    return text


def slugify(text: str) -> str:
    text = re.sub(r"<[^>]+>", "", text)
    text = unquote(text).strip().lower()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"\s+", "-", text)
    return re.sub(r"-+", "-", text).strip("-")


def anchors_for(path: Path) -> set[str]:
    anchors = set()
    text = strip_code(path.read_text(errors="replace"))
    for m in re.finditer(r"^#{1,6}\s+(.+?)\s*#*\s*$", text, flags=re.M):
        anchors.add(slugify(m.group(1)))
    for m in re.finditer(r'<a\s+[^>]*(?:id|name)="([^"]+)"', path.read_text(errors="replace"), flags=re.I):
        anchors.add(m.group(1))
    return anchors


LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
AUTOLINK_RE = re.compile(r"<((?:https?://|mailto:)[^>]+)>")


def main() -> int:
    files = collect()
    errors: list[str] = []
    checked = 0
    for f in files:
        rel_f = f.relative_to(ROOT).as_posix()
        raw = f.read_text(errors="replace")
        clean = strip_code(raw)
        links: list[str] = []
        for m in LINK_RE.finditer(clean):
            links.append(m.group(1))
        for m in re.finditer(r'(?:href|src)="([^"]+)"', clean):
            links.append(m.group(1))
        for link in links:
            if not link or link.startswith(("http://", "https://", "mailto:", "tel:", "data:", "#")):
                continue
            if link.startswith("//"):
                continue
            path_part, _, fragment = link.partition("#")
            path_part = path_part.split("?")[0]
            if not path_part:
                continue
            path_part = unquote(path_part)
            if path_part.startswith("/"):
                target = ROOT / path_part.lstrip("/")
            else:
                target = (f.parent / path_part).resolve()
            checked += 1
            if not target.exists():
                errors.append(f"{rel_f}: missing link target {link}")
                continue
            try:
                target.relative_to(ROOT)
            except ValueError:
                continue
            if fragment and target.is_file() and target.suffix == ".md":
                if unquote(fragment) not in anchors_for(target):
                    errors.append(f"{rel_f}: missing anchor #{fragment} in {target.relative_to(ROOT)}")
    if errors:
        print(f"DOCS-LINKS-FAIL: {len(errors)} problem(s) across {len(files)} files", file=sys.stderr)
        for e in errors[:80]:
            print("  " + e, file=sys.stderr)
        if len(errors) > 80:
            print(f"  ... and {len(errors) - 80} more", file=sys.stderr)
        return 1
    print(f"DOCS-LINKS-PASS: {checked} local links checked in {len(files)} Markdown files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
