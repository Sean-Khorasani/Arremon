#!/bin/sh
# TSan smoke: build an instrumented core and run async + admin module
# load/unload tests under a ThreadSanitizer wrapper. Requires gcc/clang TSan
# runtime and system OpenSSL headers; skips when TSan cannot start.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 2
BIN=${1:-$ROOT/arremon}
CC=${CC:-gcc}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/arremon-tsan-XXXXXX")
PASS=0
FAIL=0
ok() { PASS=$((PASS+1)); echo "TSAN-PASS $1"; }
bad() { FAIL=$((FAIL+1)); echo "TSAN-FAIL $1"; }
SRCS=$(ls src/*.c src/crypto/*.c src/tls/tls_openssl.c src/tls/quic_tls_openssl.c src/tls/tls_hsm_mldsa.c 2>/dev/null)
if ! $CC -O1 -g -fsanitize=thread -fno-omit-frame-pointer -Iinclude -Isrc -Isrc/tls -Isrc/crypto \
    -o "$TMP/arremon-tsan-bin" $SRCS src/header_end_x86_64.S -lssl -lcrypto -lpthread \
    >"$TMP/build.log" 2>&1; then
    bad "tsan-build ($(head -2 "$TMP/build.log" | tr '\n' ' '))"
    echo "tsan probe: $PASS passed, $FAIL failed"
    rm -rf "$TMP"
    exit 1
fi
ok "tsan-build"
if ! strings "$TMP/arremon-tsan-bin" 2>/dev/null | grep -q "__tsan_init"; then
    bad "tsan-runtime-present"
    echo "tsan probe: $PASS passed, $FAIL failed"
    rm -rf "$TMP"
    exit 1
fi
PREFIX=""
if command -v setarch >/dev/null 2>&1 && setarch "$(uname -m)" -R true >/dev/null 2>&1; then
    PREFIX="setarch $(uname -m) -R"
fi
WRAP="$TMP/arremon-tsan"
cat >"$WRAP" <<EOF
#!/bin/sh
TSAN_OPTIONS="halt_on_error=0:exitcode=0:log_path=$TMP/tsanlog" exec $PREFIX "$TMP/arremon-tsan-bin" "\$@"
EOF
chmod +x "$WRAP"
python3 - "$ROOT" "$WRAP" "$TMP" <<'PY'
import os, sys
root, wrap, tmp = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, os.path.join(root, 'test'))
sys.argv = ['module_probe.py', wrap]
import module_probe as mp
mp.WS = wrap
for fn in (mp.test_admin_module_verbs, mp.test_async_modules):
    try:
        fn()
    except Exception as e:
        mp.check(fn.__name__ + ' exception', False, repr(e))
print('TSAN-INFO module-probe %d passed, %d failed' % (mp.PASS, mp.FAIL))
for s in mp.SERVERS:
    try: s.shutdown(); s.server_close()
    except Exception: pass
for p in mp.PROCS:
    try: p.stop()
    except Exception: pass
sys.exit(1 if mp.FAIL else 0)
PY
RC=$?
if [ "$RC" -eq 0 ]; then ok "tsan-module-tests"; else bad "tsan-module-tests"; fi
if grep -Eq "WARNING: ThreadSanitizer|FATAL: ThreadSanitizer" "$TMP"/tsanlog.* 2>/dev/null; then
    bad "tsan-no-reports ($(grep -hE 'WARNING: ThreadSanitizer|FATAL: ThreadSanitizer' "$TMP"/tsanlog.* | sort | uniq -c | head -3 | tr '\n' ' '))"
else
    ok "tsan-no-reports"
fi
echo "tsan probe: $PASS passed, $FAIL failed"
rm -rf "$TMP"
[ "$FAIL" -eq 0 ]
