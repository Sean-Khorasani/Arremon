#!/bin/sh
# Issue the initial HSM-keyed ECDSA and ML-DSA certificates from the local
# Pebble ACME demo CA using Arremon's ACME module, then import each certificate
# as an X.509 object into the matching SoftHSM slot (same CKA_ID).
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
[ -x "$ARREMON_BIN" ] || sh "$HERE/build-arremon.sh"
sh "$HERE/render-conf.sh" >/dev/null
sh "$EX_ROOT/demo-ca/init-ca.sh" >/dev/null
mkdir -p "$SOCKET_DIR" 2>/dev/null || true; mkdir -p "$RUNTIME/logs" "$RUNTIME/run" "$RUNTIME/certs" "$ACME_WEBROOT"
# shellcheck disable=SC1090
. "$RUNTIME/conf/pkcs11.env"
# The demo ACME CA (Pebble) generates an ephemeral CA per process start, so
# start it first, fetch its current root, and reuse certs only when they were
# issued against that exact root (tracked by SHA-256 of the root PEM).
sh "$EX_ROOT/demo-ca/acme/start.sh"
need=0
root="$RUNTIME/certs/acme-ca-root.pem"
root_hash=$(sha256sum "$root" 2>/dev/null | awk '{print $1}')
issued_hash=$(cat "$RUNTIME/certs/acme-issued-root.sha256" 2>/dev/null || true)
if [ -z "$root_hash" ] || [ "$root_hash" != "$issued_hash" ]; then
    need=1
fi
for p in WEB_ACME_EC WEB_ACME_MLDSA; do
    eval "cert=\${${p}_CERT}"
    if [ ! -s "$cert" ] || [ "${ACME_FORCE:-0}" = "1" ]; then
        rm -f "$cert"
        need=1
    fi
done
if [ "$need" = "0" ]; then
    echo "ACME certificates already issued against the running demo CA root"
    sh "$HERE/acme-post-renew.sh"
    exit 0
fi
rm -f "$RUNTIME/certs/web-acme-ec.crt" "$RUNTIME/certs/web-acme-mldsa.crt"
pidfile="$RUNTIME/run/acme-bootstrap.pid"
rm -f "$ACME_BOOTSTRAP_ADMIN" "$pidfile"
setsid nohup "$ARREMON_BIN" "$RUNTIME/conf/acme-bootstrap.conf" \
    >"$RUNTIME/logs/acme-bootstrap.log" 2>&1 </dev/null &
pid=$!
echo "$pid" > "$pidfile"
ok=0
i=0
while [ "$i" -lt 600 ]; do
    ready=1
    for p in WEB_ACME_EC WEB_ACME_MLDSA; do
        eval "cert=\${${p}_CERT}"
        if [ ! -s "$cert" ]; then ready=0; fi
    done
    if [ "$ready" = "1" ]; then ok=1; break; fi
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    i=$((i + 1)); sleep 0.2
done
if [ "$ok" != "1" ]; then
    echo "ACME bootstrap failed (see $RUNTIME/logs/acme-bootstrap.log)" >&2
    tail -40 "$RUNTIME/logs/acme-bootstrap.log" >&2 || true
    if [ -S "$ACME_BOOTSTRAP_ADMIN" ]; then "$ARREMON_BIN" --admin "$ACME_BOOTSTRAP_ADMIN" quit >/dev/null 2>&1 || true; fi
    kill "$pid" 2>/dev/null || true
    rm -f "$pidfile"
    sh "$EX_ROOT/demo-ca/acme/stop.sh"
    exit 1
fi
for p in WEB_ACME_EC WEB_ACME_MLDSA; do
    eval "cert=\${${p}_CERT}"
    eval "uri=\${${p}_URI}"
    "$DEMO_OPENSSL" x509 -in "$cert" -noout -subject -issuer -serial >/dev/null
    echo "ACME issued: $p cert=$cert uri=$uri"
done
if [ -S "$ACME_BOOTSTRAP_ADMIN" ]; then
    "$ARREMON_BIN" --admin "$ACME_BOOTSTRAP_ADMIN" quit >/dev/null 2>&1 || true
fi
i=0
while [ "$i" -lt 40 ] && kill -0 "$pid" 2>/dev/null; do i=$((i + 1)); sleep 0.1; done
kill -9 "$pid" 2>/dev/null || true
rm -f "$pidfile" "$ACME_BOOTSTRAP_ADMIN"
sh "$HERE/acme-post-renew.sh"
sha256sum "$root" | awk '{print $1}' > "$RUNTIME/certs/acme-issued-root.sha256"
echo "ACME certificates issued and imported; demo ACME CA remains running (root $root)"
