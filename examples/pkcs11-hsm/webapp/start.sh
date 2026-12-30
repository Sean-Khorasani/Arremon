#!/bin/sh
# Start the vulnerable web app (Python backend) behind Arremon TLS.
# TLS private keys stay in SoftHSM tokens:
#   :8443 manual CSR -> demo CA ECDSA cert (HSM key)
#   :8444 ACME-issued ECDSA cert (HSM key, auto-renewed by Arremon ACME module)
#   :8445 manual CSR -> demo CA ML-DSA-65 cert (HSM key, TLS 1.3)
#   :8446 ACME-issued ML-DSA-65 cert (HSM key, TLS 1.3, auto-renewed)
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/../scripts/env.sh"
sh "$HERE/../scripts/render-conf.sh" >/dev/null
. "$RUNTIME/conf/pkcs11.env"
[ -x "$ARREMON_BIN" ] || sh "$HERE/../scripts/build-arremon.sh"
for p in WEB_MANUAL_EC WEB_ACME_EC WEB_MANUAL_MLDSA WEB_ACME_MLDSA; do
    eval "cert=\${${p}_CERT}"
    if [ ! -s "$cert" ]; then
        echo "missing certificate $cert -- running scripts/setup.sh first" >&2
        sh "$HERE/../scripts/setup.sh"
        break
    fi
done
sh "$HERE/../scripts/render-conf.sh" >/dev/null
mkdir -p "$SOCKET_DIR" 2>/dev/null || true; mkdir -p "$RUNTIME/run" "$RUNTIME/logs" "$RUNTIME/admin"

# Stop an older Arremon instance before any ACME HTTP-01 challenge listener is
# started (the one-shot bootstrap needs port ${ACME_CHALLENGE_PORT}).
if [ -S "$WEBAPP_ADMIN" ] && [ -x "$ARREMON_BIN" ]; then
    "$ARREMON_BIN" --admin "$WEBAPP_ADMIN" quit >/dev/null 2>&1 || true
    i=0
    while [ "$i" -lt 30 ]; do
        [ -S "$WEBAPP_ADMIN" ] || break
        i=$((i + 1)); sleep 0.1
    done
fi

# Start the intentionally vulnerable backend.
if ! curl -fsS --max-time 1 "http://127.0.0.1:$WEBAPP_BACKEND_PORT/healthz" >/dev/null 2>&1; then
    pkill -f "examples/pkcs11-hsm/webapp/app.py" 2>/dev/null || true
    WEBAPP_BIND="$WEBAPP_BIND" WEBAPP_BACKEND_PORT="$WEBAPP_BACKEND_PORT" \
        setsid nohup python3 "$HERE/app.py" "$WEBAPP_BACKEND_PORT" \
        >"$RUNTIME/logs/webapp-backend.log" 2>&1 </dev/null &
    echo $! > "$RUNTIME/run/webapp-backend.pid"
    i=0
    while [ "$i" -lt 60 ]; do
        if curl -fsS --max-time 1 "http://127.0.0.1:$WEBAPP_BACKEND_PORT/healthz" >/dev/null 2>&1; then break; fi
        i=$((i + 1)); sleep 0.1
    done
    if [ "$i" -ge 60 ]; then
        echo "webapp backend failed to start (see $RUNTIME/logs/webapp-backend.log)" >&2
        tail -20 "$RUNTIME/logs/webapp-backend.log" >&2 || true
        exit 1
    fi
else
    echo "webapp backend already running on :$WEBAPP_BACKEND_PORT"
fi

# ACME demo CA is needed for background renewal too. If the CA restarted
# since certs were issued, its ephemeral root changed: bootstrap new certs
# before starting TLS listeners (acme-bootstrap verifies against current root).
sh "$EX_ROOT/demo-ca/acme/start.sh"
sh "$HERE/../scripts/acme-bootstrap.sh" >/dev/null

rm -f "$WEBAPP_ADMIN"
setsid nohup "$ARREMON_BIN" "$RUNTIME/conf/webapp.conf" \
    >"$RUNTIME/logs/webapp-stdout.log" 2>&1 </dev/null &
pid=$!
echo "$pid" > "$RUNTIME/run/webapp.pid"
i=0
ok=0
while [ "$i" -lt 100 ]; do
    if curl -fsS --max-time 1 --cacert "$DEMO_CA_CERT" \
        --resolve "$WEB_MANUAL_EC_DOMAIN:$WEB_TLS_PORT_MANUAL_EC:127.0.0.1" \
        "https://$WEB_MANUAL_EC_DOMAIN:$WEB_TLS_PORT_MANUAL_EC/__arremon_health" >/dev/null 2>&1; then
        ok=1; break
    fi
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    i=$((i + 1)); sleep 0.1
done
if [ "$ok" != "1" ]; then
    echo "webapp Arremon failed to start (see $RUNTIME/logs/webapp.log and webapp-stdout.log)" >&2
    tail -30 "$RUNTIME/logs/webapp.log" >&2 2>/dev/null || true
    tail -20 "$RUNTIME/logs/webapp-stdout.log" >&2 || true
    kill "$pid" 2>/dev/null || true
    rm -f "$RUNTIME/run/webapp.pid"
    exit 1
fi
echo "webapp TLS up:"
echo "  manual ECDSA in HSM : https://$WEB_MANUAL_EC_DOMAIN:$WEB_TLS_PORT_MANUAL_EC/ (cert $WEB_MANUAL_EC_CERT, key $WEB_MANUAL_EC_URI)"
echo "  ACME ECDSA in HSM   : https://$WEB_ACME_EC_DOMAIN:$WEB_TLS_PORT_ACME_EC/ (cert $WEB_ACME_EC_CERT, key $WEB_ACME_EC_URI)"
echo "  manual ML-DSA in HSM: https://$WEB_MANUAL_MLDSA_DOMAIN:$WEB_TLS_PORT_MANUAL_MLDSA/ (cert $WEB_MANUAL_MLDSA_CERT, key $WEB_MANUAL_MLDSA_URI)"
echo "  ACME ML-DSA in HSM  : https://$WEB_ACME_MLDSA_DOMAIN:$WEB_TLS_PORT_ACME_MLDSA/ (cert $WEB_ACME_MLDSA_CERT, key $WEB_ACME_MLDSA_URI)"
echo "  plain HTTP redirect : http://127.0.0.1:$WEBAPP_HTTP_PORT/"
echo "  backend (vuln)      : http://127.0.0.1:$WEBAPP_BACKEND_PORT/ (lab only)"
echo "  admin               : $ARREMON_BIN --admin $WEBAPP_ADMIN status 0"
echo "  logs                : $RUNTIME/logs/webapp.log"
echo "  stop                : sh $HERE/stop.sh"
