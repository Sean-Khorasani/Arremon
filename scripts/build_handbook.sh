#!/bin/sh
# Build a single-page HTML and PDF documentation handbook from docs/*.md.
#
# Usage: sh scripts/build_handbook.sh [output-dir]
# Default output: build/docs-package/
# Requirements: pandoc, google-chrome (or CHROME=/path/to/chrome)
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VER=$(sed -n 's/^#define MF_VERSION "\([^"]*\)".*/\1/p' "$ROOT/src/common.h" | head -n1)
[ -n "$VER" ] || { echo "cannot determine version from src/common.h" >&2; exit 1; }
OUT=${1:-$ROOT/build/docs-package}
CHROME=${CHROME:-google-chrome}
CSS="$ROOT/scripts/paper-style.css"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/arremon-handbook-XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
command -v pandoc >/dev/null 2>&1 || { echo "pandoc not found" >&2; exit 2; }
command -v "$CHROME" >/dev/null 2>&1 || { echo "chrome not found: $CHROME" >&2; exit 2; }
mkdir -p "$OUT"

DOCS="POSITIONING ARCHITECTURE CONFIG MODULES OPERATIONS ABI WASM ACME DOCKER TESTING BENCHMARKS COVERAGE SECURITY"
COMBINED="$TMP/handbook.md"
python3 - "$ROOT" "$VER" "$COMBINED" $DOCS <<'PY'
import re, sys
from pathlib import Path
root, ver, out = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
names = sys.argv[4:]
parts = [f"---\ntitle: \"Arremon {ver} Documentation Handbook\"\nsubtitle: \"Compact C11 web server and reverse proxy — operator and developer guide\"\ndate: \"December 2026\"\n---\n"]
for name in names:
    p = root / "docs" / f"{name}.md"
    if not p.is_file():
        continue
    text = p.read_text()
    if text.startswith("---\n"):
        end = text.find("\n---", 4)
        if end != -1:
            text = text[end + 4:].lstrip("\n")
    # Remove a leading H1; use its text as a chapter heading so TOC stays clean.
    m = re.match(r"^#\s+(.*?)\s*$", text, flags=re.M)
    if m:
        title = m.group(1)
        text = text[m.end():].lstrip("\n")
        parts.append(f"\n\n# {title}\n\n" + text)
    else:
        parts.append("\n\n" + text)
    parts.append("\n\n<div class=\"pagebreak\"></div>\n")
out.write_text("\n".join(parts))
PY

html="$OUT/arremon-$VER-handbook.html"
pdf="$OUT/arremon-$VER-handbook.pdf"
pandoc "$COMBINED" \
    --from=markdown+task_lists+pipe_tables+footnotes \
    --to=html5 \
    --standalone \
    --embed-resources \
    --css="$CSS" \
    --toc \
    --toc-depth=1 \
    --metadata lang=en \
    --highlight-style=tango \
    --output="$html"
"$CHROME" --headless=new --no-sandbox --disable-gpu --hide-scrollbars \
    --no-first-run --disable-dev-shm-usage --user-data-dir="$TMP/chrome-profile" \
    --no-pdf-header-footer --virtual-time-budget=5000 \
    --print-to-pdf="$pdf" "file://$html" >/dev/null 2>&1
python3 - "$pdf" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
data = p.read_bytes()
if not data.startswith(b"%PDF") or len(data) < 10000:
    print(f"invalid handbook PDF: {p} ({len(data)} bytes)", file=sys.stderr)
    sys.exit(1)
try:
    import pypdf
    r = pypdf.PdfReader(str(p))
    text = "".join((pg.extract_text() or "") for pg in r.pages)
    if len(text.strip()) < 1000:
        print(f"handbook PDF has too little extractable text: {p}", file=sys.stderr)
        sys.exit(1)
except ImportError:
    pass
PY
if command -v pdftotext >/dev/null 2>&1; then
    pdftotext "$pdf" - 2>/dev/null | head -5 | grep -q . || { echo "handbook PDF has no text" >&2; exit 1; }
fi
echo "HANDBOOK-BUILD-PASS: ${html#$ROOT/} ($(wc -c < "$html" | tr -d ' ') bytes), ${pdf#$ROOT/} ($(wc -c < "$pdf" | tr -d ' ') bytes)"
