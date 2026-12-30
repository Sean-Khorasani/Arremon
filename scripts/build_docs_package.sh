#!/bin/sh
# Assemble a self-contained documentation package: handbook HTML/PDF, all
# paper HTML/PDF files, README index and a zip archive.
#
# Usage: sh scripts/build_docs_package.sh [output-dir]
# Default output: build/docs-package/
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VER=$(sed -n 's/^#define MF_VERSION "\([^"]*\)".*/\1/p' "$ROOT/src/common.h" | head -n1)
[ -n "$VER" ] || { echo "cannot determine version from src/common.h" >&2; exit 1; }
OUT=${1:-$ROOT/build/docs-package}
mkdir -p "$OUT/papers"

# Build source paper exports and handbook.
sh "$ROOT/scripts/build_papers.sh" "$ROOT/docs/papers/pdf"
sh "$ROOT/scripts/build_handbook.sh" "$OUT"
cp "$ROOT"/docs/papers/pdf/*.pdf "$OUT/papers/"
cp "$ROOT"/docs/papers/pdf/*.html "$OUT/papers/"

cat > "$OUT/README.txt" <<EOF
Arremon $VER documentation package
=================================

Contents:
- arremon-$VER-handbook.html / .pdf  Single-page handbook assembled from docs/
- papers/*.html / .pdf               Technical papers and benchmark report
- README.txt                         This file

The HTML files are standalone (embedded CSS) and open in any modern browser.
PDFs are generated from the same HTML via headless Chrome.
Source Markdown lives in docs/ and docs/papers/ in the repository.
EOF

ZIP="$OUT/arremon-$VER-docs.zip"
rm -f "$ZIP"
( cd "$OUT" && zip -qr "$(basename "$ZIP")" README.txt "arremon-$VER-handbook.html" "arremon-$VER-handbook.pdf" papers )
echo "DOCS-PACKAGE-PASS: $OUT/arremon-$VER-docs.zip ($(wc -c < "$ZIP" | tr -d ' ') bytes)"
