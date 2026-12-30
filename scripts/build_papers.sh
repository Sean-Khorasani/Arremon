#!/bin/sh
# Export docs/papers/*.md to styled standalone HTML and PDF.
#
# Usage: sh scripts/build_papers.sh [output-dir]
# Default output: docs/papers/pdf/
# Requirements: pandoc, google-chrome (or CHROME=/path/to/chrome)
# Each generated PDF is validated for %PDF header, size and (when available)
# pdftotext extractable text.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${1:-$ROOT/docs/papers/pdf}
CHROME=${CHROME:-google-chrome}
CSS="$ROOT/scripts/paper-style.css"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/arremon-papers-XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM

command -v pandoc >/dev/null 2>&1 || { echo "pandoc not found" >&2; exit 2; }
command -v "$CHROME" >/dev/null 2>&1 || { echo "chrome not found: $CHROME" >&2; exit 2; }
[ -f "$CSS" ] || { echo "missing stylesheet: $CSS" >&2; exit 2; }
mkdir -p "$OUT"

count=0
for md in "$ROOT"/docs/papers/*.md; do
    [ -f "$md" ] || continue
    base=$(basename "$md" .md)
    # Drop a leading H1 when front matter already supplies the title, avoiding
    # a duplicated title in the rendered PDF/HTML.
    python3 - "$md" "$TMP/$base.md" <<'PY'
import re, sys
from pathlib import Path
src, dst = Path(sys.argv[1]), Path(sys.argv[2])
text = src.read_text()
if text.startswith("---\n"):
    end = text.find("\n---", 4)
    if end != -1:
        fm = text[4:end]
        body = text[end + 4:].lstrip("\n")
        if re.search(r'^title:\s*', fm, flags=re.M):
            body = re.sub(r'^#\s+.*?\n+', '', body, count=1, flags=re.M)
        text = text[:end + 4] + "\n\n" + body

def img_repl(m):
    alt, url = m.group(1), m.group(2)
    if re.match(r'^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|/|#)', url):
        return m.group(0)
    target = (src.parent / url.split('#')[0]).resolve()
    if target.is_file():
        return f'![{alt}]({target.as_posix()})'
    return m.group(0)

text = re.sub(r'!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)', img_repl, text)
dst.write_text(text)
PY
    html="$OUT/$base.html"
    pdf="$OUT/$base.pdf"
    pandoc "$TMP/$base.md" \
        --from=markdown+task_lists+pipe_tables+footnotes \
        --to=html5 \
        --standalone \
        --embed-resources \
        --css="$CSS" \
        --toc \
        --toc-depth=2 \
        --metadata lang=en \
        --highlight-style=tango \
        --output="$html"
    # Make local links in the standalone HTML valid from docs/papers/pdf/.
    python3 - "$html" "$OUT" "$ROOT" "$md" <<'PY'
import html, os, re, sys
from pathlib import Path
html_path, out_dir, root, md_path = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4])
text = html_path.read_text()
src_dir = md_path.parent
def rewrite(m):
    attr, raw = m.group(1), html.unescape(m.group(2))
    if not raw or raw.startswith(("#", "data:", "http://", "https://", "mailto:", "tel:", "//")):
        return m.group(0)
    path, sep, frag = raw.partition("#")
    target = (src_dir / path).resolve()
    try:
        rel = os.path.relpath(target, out_dir.resolve())
    except ValueError:
        return m.group(0)
    rel = rel.replace(os.sep, "/")
    if path.endswith("/"):
        rel = rel.rstrip("/") + "/"
    if sep:
        rel += "#" + frag
    return f'{attr}="{html.escape(rel, quote=True)}"'
text = re.sub(r'\b(href|src)="([^"]*)"', rewrite, text)
html_path.write_text(text)
PY
    "$CHROME" --headless=new --no-sandbox --disable-gpu --hide-scrollbars \
        --no-first-run --disable-dev-shm-usage --user-data-dir="$TMP/chrome-profile" \
        --no-pdf-header-footer --virtual-time-budget=4000 \
        --print-to-pdf="$pdf" "file://$html" >/dev/null 2>&1
    [ -s "$pdf" ] || { echo "PDF generation failed: $pdf" >&2; exit 1; }
    python3 - "$pdf" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
data = p.read_bytes()
if not data.startswith(b"%PDF") or len(data) < 4000:
    print(f"invalid PDF: {p} ({len(data)} bytes)", file=sys.stderr)
    sys.exit(1)
try:
    import pypdf
    r = pypdf.PdfReader(str(p))
    text = "".join((pg.extract_text() or "") for pg in r.pages)
    if len(text.strip()) < 100:
        print(f"PDF has too little extractable text: {p}", file=sys.stderr)
        sys.exit(1)
except ImportError:
    pass
PY
    if command -v pdftotext >/dev/null 2>&1; then
        pdftotext "$pdf" - 2>/dev/null | head -5 | grep -q . || {
            echo "PDF has no extractable text: $pdf" >&2; exit 1; }
    fi
    count=$((count + 1))
    printf 'built %s (%s bytes)\n' "${pdf#$ROOT/}" "$(wc -c < "$pdf" | tr -d ' ')"
done
[ "$count" -gt 0 ] || { echo "no papers found under docs/papers" >&2; exit 1; }
echo "PAPERS-BUILD-PASS: $count papers exported to ${OUT#$ROOT/}"
