#!/bin/sh
# Verify a built Arremon release directory (archives, checksums, packages, SBOM).
# Usage: sh scripts/verify_release.sh [release-dir]
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REL=${1:-$ROOT/release}
VER=$(sed -n 's/^#define MF_VERSION "\([^"]*\)".*/\1/p' "$ROOT/src/common.h" | head -n1)
[ -n "$VER" ] || { echo "cannot determine version" >&2; exit 1; }
[ -d "$REL" ] || { echo "release dir not found: $REL" >&2; exit 1; }

python3 - "$REL" "$VER" <<'PY'
import hashlib, os, re, subprocess, sys, zipfile
from pathlib import Path

rel = Path(sys.argv[1]); ver = sys.argv[2]
errors = []
def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

# 1. Checksums (paths are flat asset basenames; packages live under linux-*/packages)
sums = rel / 'SHA256SUMS'
if not sums.is_file():
    errors.append('missing SHA256SUMS')
else:
    entries = 0
    for line in sums.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.strip()
        candidates = [rel / name, rel / 'linux-x86_64' / 'packages' / name]
        p = next((c for c in candidates if c.is_file()), None)
        if not p:
            errors.append(f'SHA256SUMS lists missing file: {name}')
            continue
        if sha256(p) != digest:
            errors.append(f'checksum mismatch: {name}')
        entries += 1
    if entries < 20:
        errors.append(f'too few checksum entries: {entries}')
    print(f'checksums verified: {entries} entries')

# 2. Archives and variants
bundles = ['static-site', 'core-only', 'modular-static', 'embedded-waf', 'llm-guard',
           'third-party-waf', 'pkcs11-hsm', 'tls-pq-demo', 'dict-delta-demo',
           'zero-downtime-reload', 'web-app', 'api-gateway', 'reverse-proxy']
expected_zips = [f'arremon-{ver}-{b}-linux-x86_64.zip' for b in bundles]
for z in sorted(rel.glob('arremon-*.zip')):
    if not zipfile.is_zipfile(z):
        errors.append(f'not a zip: {z.name}')
        continue
    try:
        with zipfile.ZipFile(z) as zf:
            bad = zf.testzip()
            if bad:
                errors.append(f'corrupt zip entry {z.name}: {bad}')
    except Exception as e:
        errors.append(f'zip test failed {z.name}: {e}')
for name in expected_zips:
    if not (rel / name).is_file():
        errors.append(f'missing bundle zip: {name}')
variants = sorted([p for p in (rel / 'linux-x86_64').glob(f'arremon-{ver}-linux-*') if p.is_dir()])
if len(variants) < 4:
    errors.append(f'expected 4 binary variants, found {len(variants)}')
for v in variants:
    for f in ('arremon', 'arremon.conf', 'README.md', 'SHA256SUMS', 'SBOM.json', 'LICENSE'):
        if not (v / f).is_file():
            errors.append(f'{v.name}: missing {f}')
    if (v / 'arremon').is_file():
        r = subprocess.run([str(v / 'arremon'), '--version'], capture_output=True, text=True)
        if f'arremon {ver}' not in (r.stdout + r.stderr):
            errors.append(f'{v.name}: --version did not report arremon {ver}')
print(f'variants checked: {len(variants)}, bundles checked: {len(expected_zips)}')

# 3. Packages
pkgs = rel / 'linux-x86_64' / 'packages'
debs = sorted(pkgs.glob(f'arremon*_{ver}_*.deb'))
rpms = sorted(pkgs.glob(f'arremon*-{ver}-*.x86_64.rpm'))
if len(debs) != 2:
    errors.append(f'expected 2 .deb packages, found {len(debs)}')
if len(rpms) != 2:
    errors.append(f'expected 2 .rpm packages, found {len(rpms)}')
for d in debs:
    r = subprocess.run(['dpkg-deb', '-f', str(d), 'Version'], capture_output=True, text=True)
    if r.stdout.strip() != ver:
        errors.append(f'{d.name}: package version {r.stdout.strip()!r} != {ver}')
print(f'packages checked: {len(debs)} deb, {len(rpms)} rpm')

# 4. README / llm-guard inclusion
readme = rel / 'README.md'
if not readme.is_file() or f'Arremon {ver}' not in readme.read_text():
    errors.append('release README missing version header')
if not (rel / f'arremon-{ver}-llm-guard-linux-x86_64.zip').is_file():
    errors.append('llm-guard bundle missing')
if not (rel / f'arremon-{ver}-llm-guard-linux-x86_64.zip').is_file():
    pass
else:
    with zipfile.ZipFile(rel / f'arremon-{ver}-llm-guard-linux-x86_64.zip') as zf:
        names = zf.namelist()
        if not any(n.endswith('/app/lab_cases.py') for n in names):
            errors.append('llm-guard bundle missing app/lab_cases.py')
        if not any(n.endswith('/modules/libarremon_mod_llm_guard.so') for n in names):
            errors.append('llm-guard bundle missing llm_guard module')

if errors:
    for e in errors:
        print(f'RELEASE-FAIL: {e}', file=sys.stderr)
    sys.exit(1)
print(f'RELEASE-VERIFY-PASS: Arremon {ver} ({len(variants)} variants, {len(expected_zips)} bundles, {len(debs) + len(rpms)} packages)')
PY
