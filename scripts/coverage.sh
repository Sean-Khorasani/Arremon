#!/bin/sh
# Build an instrumented copy of Arremon in a temp directory and collect gcov data.
# Usage: sh scripts/coverage.sh [fast|full]
#   fast (default): build core + run examples_probe.py
#   full: build core/modules + run make test
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
MODE=${1:-fast}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/arremon-coverage-XXXXXX")
trap 'rm -rf "$TMP"' EXIT
echo "copying source tree to $TMP ..."
tar -C "$ROOT" \
    --exclude=./.git --exclude=./local --exclude=./release --exclude=./build \
    --exclude=./old --exclude=./website/dist --exclude='./examples/*/runtime' \
    --exclude='./examples/*/data' --exclude='*.o' --exclude='*.gcda' --exclude='*.gcno' \
    -cf - . | tar -C "$TMP" -xf -
cd "$TMP"
CFLAGS='-O0 -g -Wall -Wextra --coverage -ffunction-sections -fdata-sections' LDFLAGS='--coverage' \
    make -j"$(nproc)" arremon
if [ "$MODE" = "full" ]; then
    CFLAGS='-O0 -g -Wall -Wextra --coverage -ffunction-sections -fdata-sections' \
        make -j"$(nproc)" modules
    sh test/run_tests.sh ./arremon ./arremon.conf
else
    CFLAGS='-O0 -g -Wall -Wextra --coverage -ffunction-sections -fdata-sections' \
        make -j"$(nproc)" modules >/dev/null 2>&1 || true
    python3 test/examples_probe.py ./arremon || true
fi
echo "collecting gcov summary ..."
( cd src && gcov -b -c *.c 2>/dev/null | grep -E '^File |^Lines executed' | head -80 ) || true
echo "coverage data generated in temporary build directory (removed on exit)."
echo "For HTML reports, run the documented commands in a persistent scratch checkout (see docs/COVERAGE.md)."
