#!/bin/sh
# Start the local Pebble ACME demo CA with config/certs under runtime/acme-ca.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/../../scripts/env.sh"
PEBBLE_BIN="$RUNTIME/bin/pebble"
sh "$HERE/build.sh"
mkdir -p "$ACME_CA_RUNTIME" "$RUNTIME/logs"
if [ -f "$ACME_CA_PIDFILE" ]; then
    old=$(cat "$ACME_CA_PIDFILE" 2>/dev/null || true)
    if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
        echo "ACME demo CA already running (pid $old)"
        exit 0
    fi
    rm -f "$ACME_CA_PIDFILE"
fi
TLS_CERT="$ACME_CA_RUNTIME/pebble-api.crt"
TLS_KEY="$ACME_CA_RUNTIME/pebble-api.key"
if [ ! -s "$TLS_CERT" ] || [ ! -s "$TLS_KEY" ]; then
    "$DEMO_OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -keyout "$TLS_KEY" -out "$TLS_CERT" -days 365 \
        -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
        >/dev/null 2>&1
    chmod 600 "$TLS_KEY"
fi
python3 - "$ACME_CA_RUNTIME/pebble-config.json" <<PY
import json, os, sys
listen = os.environ["ACME_CA_LISTEN"]
mgmt = os.environ["ACME_CA_MANAGEMENT"]
challenge_port = int(os.environ["ACME_CHALLENGE_PORT"].split(":")[-1])
tls_port = int(os.environ["ACME_CA_TLS_PORT"].split(":")[-1])
cfg = {
  "pebble": {
    "listenAddress": listen,
    "managementListenAddress": mgmt,
    "certificate": os.environ["ACME_CA_RUNTIME"] + "/pebble-api.crt",
    "privateKey": os.environ["ACME_CA_RUNTIME"] + "/pebble-api.key",
    "httpPort": challenge_port,
    "tlsPort": tls_port,
    "ocspResponderURL": "",
    "externalAccountBindingRequired": False,
    "domainBlocklist": ["blocked-domain.example"],
    "retryAfter": {"authz": 1, "order": 1},
    "keyAlgorithm": "ecdsa",
    "profiles": {
      "default": {"description": "Arremon HSM lab demo CA profile", "validityPeriod": 7776000},
      "shortlived": {"description": "Short-lived test profile", "validityPeriod": 518400}
    }
  }
}
open(sys.argv[1], "w").write(json.dumps(cfg, indent=2) + "\n")
PY
setsid nohup "$PEBBLE_BIN" -config "$ACME_CA_RUNTIME/pebble-config.json" \
    >"$ACME_CA_LOG" 2>&1 </dev/null &
pid=$!
echo "$pid" > "$ACME_CA_PIDFILE"
i=0
while [ "$i" -lt 80 ]; do
    if python3 - "$ACME_CA_LISTEN" <<'PY'
import socket, sys
host, _, port = sys.argv[1].rpartition(":")
try:
    s = socket.create_connection((host or "127.0.0.1", int(port)), 0.2)
    s.close()
except OSError:
    sys.exit(1)
PY
    then
        # Publish the ephemeral Pebble root CA PEM for verification (trust anchor).
        curl -sk "https://$ACME_CA_MANAGEMENT/roots/0" -o "$RUNTIME/certs/acme-ca-root.pem" || true
        echo "ACME demo CA up: pid=$pid directory=$ACME_CA_DIRECTORY log=$ACME_CA_LOG"
        echo "ACME root CA: $RUNTIME/certs/acme-ca-root.pem"
        exit 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    i=$((i + 1)); sleep 0.1
done
echo "ACME demo CA failed to start (see $ACME_CA_LOG)" >&2
tail -20 "$ACME_CA_LOG" >&2 || true
kill "$pid" 2>/dev/null || true
rm -f "$ACME_CA_PIDFILE"
exit 1
