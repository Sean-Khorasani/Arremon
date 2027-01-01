#!/bin/sh
# Start two Janus CryptoBOM replicas (shared PostgreSQL + shared signing/JWT
# keys) and the Arremon HTTPS front door for SPA + API/WebSocket pooling.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"

[ -n "${JANUS_REPO:-}" ] && [ -d "$JANUS_REPO" ] || { echo "start.sh: set JANUS_REPO to the Janus CryptoBOM checkout" >&2; exit 1; }
[ -x "$JANUS_SERVER_BIN" ] || { echo "start.sh: missing $JANUS_SERVER_BIN -- run scripts/setup.sh first" >&2; exit 1; }
[ -x "$ARREMON_RUN_BIN" ] || { echo "start.sh: missing $ARREMON_RUN_BIN -- run scripts/setup.sh first" >&2; exit 1; }
[ -s "$DB_URL_FILE" ] || { echo "start.sh: missing $DB_URL_FILE -- run scripts/setup.sh first" >&2; exit 1; }
[ -s "$TLS_CERT" ] || { echo "start.sh: missing TLS certificate $TLS_CERT -- run scripts/setup.sh first" >&2; exit 1; }
[ -f "$UI_DIR/index.html" ] || { echo "start.sh: missing UI bundle $UI_DIR/index.html -- run scripts/setup.sh first" >&2; exit 1; }

mkdir -p "$RUN" "$LOGS" "$SOCK_DIR"
rm -f "$ADMIN_SOCK"
python3 "$HERE/render-conf.py" >/dev/null

stop_pidfile() {
    pidfile=$1
    [ -f "$pidfile" ] || return 0
    pid=$(cat "$pidfile" 2>/dev/null || true)
    rm -f "$pidfile"
    [ -n "$pid" ] || return 0
    kill "$pid" 2>/dev/null || true
    i=0
    while [ "$i" -lt 40 ] && kill -0 "$pid" 2>/dev/null; do i=$((i + 1)); sleep 0.1; done
    kill -9 "$pid" 2>/dev/null || true
}
# Stop any prior instance owned by this example.
stop_pidfile "$RUN/arremon.pid"
stop_pidfile "$RUN/janus-1.pid"
stop_pidfile "$RUN/janus-2.pid"

port_busy() {
    python3 - "$1" <<'PY' >/dev/null 2>&1
import socket, sys
try:
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 0.2)
    s.close()
    sys.exit(0)
except OSError:
    sys.exit(1)
PY
}
for p in "$ARREMON_HTTPS_PORT" "$ARREMON_GRPC_PORT" "$JANUS_HTTP_PORT_1" "$JANUS_HTTP_PORT_2" "$JANUS_GRPC_PORT_1" "$JANUS_GRPC_PORT_2"; do
    if port_busy "$p"; then
        echo "start.sh: port $p is already in use; stop the other process or override the port in config.env" >&2
        sh "$HERE/stop-all.sh" >/dev/null 2>&1 || true
        exit 1
    fi
done

DB_URL=$(cat "$DB_URL_FILE")
# If setup.sh created the disposable PostgreSQL container, make sure it is running
# (stop-all.sh stops but keeps it for fast restart).
if grep -q "@127.0.0.1:${PG_PORT}/janus" "$DB_URL_FILE" 2>/dev/null; then
    if command -v docker >/dev/null 2>&1 && docker inspect "$PG_CONTAINER" >/dev/null 2>&1; then
        if ! docker inspect -f '{{.State.Running}}' "$PG_CONTAINER" 2>/dev/null | grep -q true; then
            echo "starting demo PostgreSQL container $PG_CONTAINER ..."
            docker start "$PG_CONTAINER" >/dev/null
        fi
        i=0
        while [ "$i" -lt 60 ]; do
            docker exec "$PG_CONTAINER" pg_isready -U janus -d janus >/dev/null 2>&1 && break
            i=$((i + 1)); sleep 0.25
        done
        [ "$i" -lt 60 ] || { echo "start.sh: PostgreSQL container $PG_CONTAINER is not ready" >&2; exit 1; }
    else
        echo "start.sh: demo PostgreSQL container $PG_CONTAINER not found -- run scripts/setup.sh" >&2
        exit 1
    fi
fi
JWT_FILE="$JWT_SECRET_FILE"
SIGN_FILE="$COMMAND_SIGNING_KEY_FILE"

launch_janus() {
    n=$1; http_port=$2; grpc_port=$3
    log="$LOGS/janus-$n.log"
    pidfile="$RUN/janus-$n.pid"
    (
        cd "$JANUS_REPO"
        if [ -f "$RUNTIME/janus-hsm.env" ]; then
            set -a
            . "$RUNTIME/janus-hsm.env"
            set +a
        fi
        # setsid may fork when the caller is a process-group leader; have the
        # inner shell write its own PID before exec so the pidfile tracks the
        # actual server process, not the setsid wrapper.
        setsid nohup sh -c 'pidfile=$1; shift; echo $$ > "$pidfile"; exec "$@"' sh "$pidfile" \
            env \
            JANUS_DATABASE_URL_FILE="$DB_URL_FILE" \
            JANUS_HTTP_ADDR="${JANUS_BIND}:${http_port}" \
            JANUS_GRPC_ADDR="127.0.0.1:${grpc_port}" \
            JANUS_COMMAND_SIGNING_KEY_FILE="$SIGN_FILE" \
            JANUS_JWT_SECRET_FILE="$JWT_FILE" \
            JANUS_AGENT_KEY_MASTER_FILE="$AGENT_KEY_MASTER_FILE" \
            JANUS_ADMIN_PASSWORD_FILE="$ADMIN_PASSWORD_FILE" \
            JANUS_UI_DIR="$UI_DIR" \
            JANUS_CORS_ORIGIN="https://localhost:${ARREMON_HTTPS_PORT},https://127.0.0.1:${ARREMON_HTTPS_PORT}" \
            JANUS_API_RATE_LIMIT_PER_MIN="$JANUS_API_RATE_LIMIT_PER_MIN" \
            JANUS_TRUSTED_PROXIES="$JANUS_TRUSTED_PROXIES" \
            "$JANUS_SERVER_BIN" >"$log" 2>&1 </dev/null &
    )
}

wait_http() {
    url=$1; pidfile=$2; tries=${3:-120}; i=0
    while [ "$i" -lt "$tries" ]; do
        if curl -kfsS --noproxy '*' --max-time 1 "$url" >/dev/null 2>&1; then return 0; fi
        if [ -f "$pidfile" ]; then
            pid=$(cat "$pidfile" 2>/dev/null || true)
            if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then return 1; fi
        fi
        i=$((i + 1)); sleep 0.15
    done
    return 1
}

echo "starting Janus replicas (HTTP ${JANUS_HTTP_PORT_1}/${JANUS_HTTP_PORT_2}, gRPC ${JANUS_GRPC_PORT_1}/${JANUS_GRPC_PORT_2}) ..."
launch_janus 1 "$JANUS_HTTP_PORT_1" "$JANUS_GRPC_PORT_1"
launch_janus 2 "$JANUS_HTTP_PORT_2" "$JANUS_GRPC_PORT_2"
for n in 1 2; do
    if [ "$n" = "1" ]; then hp=$JANUS_HTTP_PORT_1; else hp=$JANUS_HTTP_PORT_2; fi
    if ! wait_http "http://127.0.0.1:${hp}/api/health" "$RUN/janus-$n.pid"; then
        echo "start.sh: Janus replica $n failed to start (see $LOGS/janus-$n.log)" >&2
        tail -20 "$LOGS/janus-$n.log" >&2 || true
        sh "$HERE/stop-all.sh" >/dev/null 2>&1 || true
        exit 1
    fi
done
# Re-render now that the server has created/migrated the schema (also refreshes
# the agent config; safe/idempotent).
python3 "$HERE/render-conf.py" >/dev/null

# --- Arremon front door ------------------------------------------------------
ARREMON_ENV="MF_MODULE_DIR=$ARREMON_MODULE_DIR"
if [ "$ARREMON_TLS_MODE" = "pkcs11" ]; then
    export SOFTHSM2_CONF="$HSM_DIR/softhsm2.conf"
    PREFIX="${ARREMON_OPENSSL_PREFIX:-$HOME/.local/openssl-4.1.1}"
    if [ -d "$PREFIX/lib" ]; then
        export LD_LIBRARY_PATH="$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    fi
    export OPENSSL_CONF="${OPENSSL_CONF:-/dev/null}"
fi
rm -f "$ADMIN_SOCK"
echo "starting Arremon front door (${ARREMON_TLS_MODE} TLS) on https://127.0.0.1:${ARREMON_HTTPS_PORT}/ ..."
(
    cd "$ARREMON_ROOT"
    setsid nohup sh -c 'pidfile=$1; shift; echo $$ > "$pidfile"; exec "$@"' sh "$RUN/arremon.pid" \
        env "$ARREMON_ENV" "$ARREMON_RUN_BIN" "$ARREMON_CONF" \
        >"$LOGS/arremon.log" 2>&1 </dev/null &
)
if ! wait_http "https://127.0.0.1:${ARREMON_HTTPS_PORT}/__arremon_health" "$RUN/arremon.pid"; then
    echo "start.sh: Arremon failed to start (see $LOGS/arremon.log)" >&2
    tail -20 "$LOGS/arremon.log" >&2 || true
    sh "$HERE/stop-all.sh" >/dev/null 2>&1 || true
    exit 1
fi

echo
echo "Janus CryptoBOM behind Arremon is up:"
echo "  Dashboard (HTTPS): https://localhost:${ARREMON_HTTPS_PORT}/  (self-signed local cert)"
echo "  Janus replicas:    http://127.0.0.1:${JANUS_HTTP_PORT_1}/  http://127.0.0.1:${JANUS_HTTP_PORT_2}/"
echo "  Janus gRPC:        127.0.0.1:${JANUS_GRPC_PORT_1} / 127.0.0.1:${JANUS_GRPC_PORT_2} (loopback only, behind Arremon)"
echo "  Agent gRPC (mTLS): https://localhost:${ARREMON_GRPC_PORT}/  (client cert: $AGENT_CLIENT_CERT)"
echo "  Admin login:       admin (password file: $ADMIN_PASSWORD_FILE)"
echo "  Rendered config:   $ARREMON_CONF"
echo "  Logs:              $LOGS/"
echo "  Probe:             python3 $EX_ROOT/scripts/probe.py"
echo "  Stop:              sh $EX_ROOT/scripts/stop-all.sh"
