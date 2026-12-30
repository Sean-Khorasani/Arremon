#!/bin/sh
# Generate a CycloneDX-style JSON SBOM for a Arremon binary + module directory.
# Usage: scripts/generate_sbom.sh <output.json> <arremon-binary> [module-dir]
set -eu
if [ "$#" -lt 2 ]; then
    echo "usage: $0 <output.json> <arremon-binary> [module-dir]" >&2
    exit 2
fi
OUT="$1"
BIN="$2"
MOD_DIR="${3:-}"
python3 - "$OUT" "$BIN" "$MOD_DIR" <<'PY'
import hashlib, json, os, re, subprocess, sys, time
out, bin_path, mod_dir = sys.argv[1], sys.argv[2], sys.argv[3]

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()

def version_of(path):
    try:
        r = subprocess.run([path, '--version'], capture_output=True, text=True, timeout=3)
        parts = (r.stdout or r.stderr).split()
        if len(parts) >= 2 and parts[0] == 'arremon':
            return parts[1]
    except Exception:
        pass
    return 'unknown'

def ldd_libs(path):
    libs = []
    try:
        r = subprocess.run(['ldd', path], capture_output=True, text=True, timeout=5)
        for line in r.stdout.splitlines():
            m = re.search(r'=>\s+(\S+\.so[^\s]*)', line)
            if not m:
                m = re.match(r'\s*(/\S+\.so[^\s]*)', line)
            if m:
                libs.append(os.path.realpath(m.group(1)))
    except Exception:
        pass
    return sorted(set(p for p in libs if os.path.exists(p)))

def hashes(path):
    return [{"alg": "SHA-256", "content": sha256(path)}]

components = []
seen_libs = set()
ver = version_of(bin_path)
components.append({
    "type": "application",
    "name": "arremon",
    "version": ver,
    "bom-ref": "pkg:generic/arremon@" + ver,
    "hashes": hashes(bin_path),
    "properties": [{"name": "arremon:path", "value": os.path.basename(bin_path)}],
})
for lib in ldd_libs(bin_path):
    seen_libs.add(lib)
    components.append({
        "type": "library",
        "name": os.path.basename(lib),
        "version": "system",
        "bom-ref": "file:" + lib,
        "hashes": hashes(lib),
        "properties": [{"name": "arremon:path", "value": lib}],
    })
if mod_dir and os.path.isdir(mod_dir):
    for fn in sorted(os.listdir(mod_dir)):
        if not fn.endswith('.so'):
            continue
        path = os.path.join(mod_dir, fn)
        if not os.path.isfile(path):
            continue
        name = fn
        digest = sha256(path)
        props = []
        manifest = path + '.manifest'
        key_id = ''
        if os.path.exists(manifest):
            m = open(manifest, errors='replace').read()
            name_m = re.search(r'^name=(.+)$', m, re.M)
            if name_m:
                name = name_m.group(1).strip()
            if re.search(r'^sig=ed25519:', m, re.M):
                props.append({"name": "arremon:signed", "value": "ed25519"})
            k = re.search(r'^key_id=(.+)$', m, re.M)
            if k:
                key_id = k.group(1).strip()
                props.append({"name": "arremon:key_id", "value": key_id})
        components.append({
            "type": "library",
            "name": "arremon-module-" + name,
            "version": "1.0.0",
            "bom-ref": "arremon:module:" + name,
            "hashes": hashes(path),
            "properties": props + [{"name": "arremon:path",
                                    "value": "modules/" + fn}],
        })
        for lib in ldd_libs(path):
            if lib in seen_libs:
                continue
            seen_libs.add(lib)
            components.append({
                "type": "library",
                "name": os.path.basename(lib),
                "version": "system",
                "bom-ref": "file:" + lib,
                "hashes": hashes(lib),
                "properties": [{"name": "arremon:path", "value": lib}],
            })
bom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(
            int(os.environ.get("SOURCE_DATE_EPOCH", time.time())))),
        "tools": [{"name": "arremon-generate-sbom"}],
        "component": {"type": "application", "name": "arremon", "version": ver},
    },
    "components": components,
}
with open(out, 'w') as f:
    json.dump(bom, f, indent=2, sort_keys=True)
    f.write('\n')
PY
