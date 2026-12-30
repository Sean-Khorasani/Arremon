#!/bin/sh
# Build a flat Debian/Ubuntu apt repository from release .deb packages.
# Usage: sh scripts/build_apt_repo.sh [packages-dir] [output-dir]
# Env: APT_SIGN_KEY=<gpg key id> to sign Release/InRelease (optional)
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PKG_DIR=${1:-$ROOT/release/linux-x86_64/packages}
OUT=${2:-$ROOT/release/repo/apt}
command -v dpkg-scanpackages >/dev/null 2>&1 || { echo "dpkg-scanpackages not found (install dpkg-dev)" >&2; exit 2; }
[ -d "$PKG_DIR" ] || { echo "packages dir not found: $PKG_DIR" >&2; exit 1; }
rm -rf "$OUT"
mkdir -p "$OUT/pool/main" "$OUT/dists/stable/main/binary-amd64"
cp "$PKG_DIR"/*.deb "$OUT/pool/main/"
( cd "$OUT" && dpkg-scanpackages --multiversion pool /dev/null > dists/stable/main/binary-amd64/Packages )
gzip -9c "$OUT/dists/stable/main/binary-amd64/Packages" > "$OUT/dists/stable/main/binary-amd64/Packages.gz"
python3 - "$OUT" <<'PY'
import hashlib, sys, time
from pathlib import Path
out = Path(sys.argv[1])
base = out / 'dists' / 'stable'
files = [base / 'main' / 'binary-amd64' / 'Packages',
         base / 'main' / 'binary-amd64' / 'Packages.gz']
def digest(p, alg):
    h = hashlib.new(alg)
    h.update(p.read_bytes())
    return h.hexdigest()
lines = [
    'Origin: Arremon', 'Label: Arremon', 'Suite: stable', 'Codename: stable',
    'Architectures: amd64', 'Components: main',
    'Date: ' + time.strftime('%a, %d %b %Y %H:%M:%S UTC', time.gmtime()),
    'Description: Arremon local apt repository',
]
for alg, label in (('md5', 'MD5Sum'), ('sha256', 'SHA256')):
    lines.append(label + ':')
    for p in files:
        rel = p.relative_to(base).as_posix()
        lines.append(f' {digest(p, alg)} {p.stat().st_size:8d} {rel}')
(base / 'Release').write_text('\n'.join(lines) + '\n')
PY
if [ -n "${APT_SIGN_KEY:-}" ]; then
    command -v gpg >/dev/null 2>&1 || { echo "APT_SIGN_KEY set but gpg missing" >&2; exit 2; }
    ( cd "$OUT/dists/stable" && gpg --batch --yes --armor --detach-sign --local-user "$APT_SIGN_KEY" -o Release.gpg Release && gpg --batch --yes --clearsign --local-user "$APT_SIGN_KEY" -o InRelease Release )
    echo "signed apt repository with $APT_SIGN_KEY"
fi
echo "apt repo built: $OUT"
echo "  deb [trusted=yes] file://$OUT stable main"
