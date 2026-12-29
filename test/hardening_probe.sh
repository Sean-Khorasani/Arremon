#!/bin/sh
# P7 hardening smoke: deterministic ASan/UBSan parser fuzzing, static analysis
# over core + modules, valgrind module load/unload/reload leak sanity, and a
# ThreadSanitizer async/admin smoke over the built module fixtures.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 2
BIN=${1:-$ROOT/minnow}
echo "== deterministic fuzz (ASan/UBSan) =="
make -s test/fuzz_lite
./test/fuzz_lite "${FUZZ_ITERS:-5000}"
echo "== static analysis (core + modules) =="
sh test/static_analysis.sh
echo "== valgrind module lifecycle =="
python3 test/hardening_probe.py "$BIN"
echo "== ThreadSanitizer async/admin smoke =="
sh test/tsan_probe.sh "$BIN"
echo "hardening probe: PASS"
