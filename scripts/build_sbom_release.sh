#!/bin/sh
# Build a combined CycloneDX SBOM for a release directory and a SHA-256 sidecar.
# Usage: sh scripts/build_sbom_release.sh [release-dir] [output-json]
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REL=${1:-$ROOT/release}
VER=$(sed -n 's/^#define MF_VERSION "\([^"]*\)".*/\1/p' "$ROOT/src/common.h" | head -n1)
OUT=${2:-$REL/arremon-$VER-SBOM.json}
[ -d "$REL" ] || { echo "release dir not found: $REL" >&2; exit 1; }
TMP=$(mktemp -d "${TMPDIR:-/tmp}/arremon-sbom-XXXXXX")
trap 'rm -rf "$TMP"' EXIT
# Reuse the per-binary SBOM generator for the first binary variant.
VARIANT=$(find "$REL/linux-x86_64" -maxdepth 1 -type d -name "arremon-$VER-linux-*" | sort | head -n1)
[ -n "$VARIANT" ] || { echo "no binary variant found under $REL/linux-x86_64" >&2; exit 1; }
sh "$ROOT/scripts/generate_sbom.sh" "$TMP/base.json" "$VARIANT/arremon" "$VARIANT/modules"
python3 - "$TMP/base.json" "$REL" "$OUT" "$VER" <<'PY'
import hashlib, json, sys, time
from pathlib import Path
base, rel, out, ver = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
doc = json.loads(base.read_text())
doc.setdefault('metadata', {})['component'] = {
    'type': 'application', 'name': 'arremon', 'version': ver,
    'description': 'Combined release SBOM for Arremon archives, bundles and packages'
}
doc['metadata']['timestamp'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
components = doc.setdefault('components', [])
def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()
assets = sorted([p for p in rel.iterdir() if p.is_file() and p.suffix in ('.zip', '.deb', '.rpm')])
assets += sorted((rel / 'linux-x86_64' / 'packages').glob('*.deb'))
assets += sorted((rel / 'linux-x86_64' / 'packages').glob('*.rpm'))
seen = {c.get('bom-ref') for c in components}
for p in assets:
    if not p.is_file():
        continue
    kind = 'file' if p.suffix == '.zip' else 'file'
    ref = f'release-asset:{p.name}'
    if ref in seen:
        continue
    components.append({
        'type': 'file' if p.suffix != '.zip' else 'application',
        'name': p.name,
        'version': ver,
        'bom-ref': ref,
        'hashes': [{'alg': 'SHA-256', 'content': sha(p)}],
        'properties': [{'name': 'arremon:release-asset', 'value': p.name}],
    })
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(doc, indent=2, sort_keys=True) + '\n')
print(f'wrote {out} ({len(components)} components)')
PY
( cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256" )
echo "SBOM-SHA256: $(cat "$OUT.sha256")"
