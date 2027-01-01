#!/bin/sh
# Prepare the Janus + Arremon example: build UI/server artifacts, generate demo
# secrets and TLS material, start a disposable PostgreSQL container, and render
# runtime configs. Re-run after changing flags or sources; safe to repeat.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

MODE_SET=""
RESET=0
JANUS_HSM_REQ=0
for arg in "$@"; do
    case "$arg" in
        --hsm) MODE_SET=pkcs11 ;;
        --pem) MODE_SET=pem ;;
        --janus-hsm) JANUS_HSM_REQ=1 ;;
        --reset) RESET=1 ;;
        -h|--help)
            cat <<'EOF'
Usage: sh examples/janus/scripts/setup.sh [--pem|--hsm] [--janus-hsm] [--reset]

  --pem        (default) TLS certificate + private key files generated locally
  --hsm        SoftHSM/PKCS#11 TLS private key via Arremon's pkcs11 module
               (builds an OpenSSL-backend Arremon into runtime/bin)
  --janus-hsm  also initialize a SoftHSM token for Janus PKCS#11 command
               signing (writes runtime/janus-hsm.env; start.sh sources it)
  --reset      regenerate secrets/certs (new DB password; recreates demo container)

Environment: JANUS_REPO (Janus CryptoBOM checkout), JANUS_BIND, ports,
JANUS_DATABASE_URL (use an existing PostgreSQL instead of Docker), etc.
See config.env and README.md.
EOF
            exit 0 ;;
        *) echo "setup.sh: unknown argument: $arg" >&2; exit 2 ;;
    esac
done

. "$HERE/env.sh"
if [ -n "$MODE_SET" ]; then
    ARREMON_TLS_MODE="$MODE_SET"
    export ARREMON_TLS_MODE
    . "$HERE/env.sh"
fi

if [ -z "${JANUS_REPO:-}" ] || [ ! -d "$JANUS_REPO" ]; then
    echo "setup.sh: Janus repo not found. Clone Janus CryptoBOM next to Arremon or set JANUS_REPO=/path/to/Janus_CryptoBOM." >&2
    exit 1
fi
if [ ! -f "$JANUS_REPO/server/go.mod" ] && [ ! -x "$JANUS_REPO/server/janus-server" ]; then
    echo "setup.sh: $JANUS_REPO does not look like the Janus CryptoBOM repository" >&2
    exit 1
fi

mkdir -p "$RUNTIME/bin" "$CONF_DIR" "$LOGS" "$RUN" "$SECRETS" "$TLS_DIR" "$AGENT_SCAN_ROOT" "$RUNTIME/agent" "$SOCK_DIR"
chmod 700 "$SECRETS"

if [ "$RESET" = "1" ]; then
    echo "setup.sh: --reset: removing generated secrets and TLS material"
    rm -rf "$SECRETS" "$TLS_DIR" "$HSM_DIR" "$RUNTIME/ui" "$RUNTIME/bin/janus-server" "$RUNTIME/janus-agent.toml"
    rm -f "$RUNTIME/tls-mode" "$CONF_DIR"/*.conf
    mkdir -p "$SECRETS" "$TLS_DIR" "$AGENT_SCAN_ROOT"
    chmod 700 "$SECRETS"
fi

# --- Janus dashboard UI bundle ----------------------------------------------
if [ ! -f "$JANUS_REPO/ui/dist/index.html" ]; then
    if command -v npm >/dev/null 2>&1; then
        echo "setup.sh: building Janus UI (npm) ..."
        (
            cd "$JANUS_REPO/ui"
            if [ ! -d node_modules ]; then
                if [ -f package-lock.json ]; then npm ci; else npm install; fi
            fi
            npm run build
        )
    else
        echo "setup.sh: $JANUS_REPO/ui/dist/index.html missing and npm is not installed." >&2
        echo "          Build the Janus UI (cd $JANUS_REPO/ui && npm ci && npm run build) or unpack a release bundle." >&2
        exit 1
    fi
fi
[ -f "$JANUS_REPO/ui/dist/index.html" ] || { echo "setup.sh: Janus UI build did not produce index.html" >&2; exit 1; }
rm -rf "$UI_DIR"
mkdir -p "$UI_DIR"
cp -R "$JANUS_REPO/ui/dist/." "$UI_DIR/"
echo "setup.sh: copied Janus UI bundle to $UI_DIR"

# --- Janus server binary -----------------------------------------------------
if [ "${SKIP_BUILD:-0}" != "1" ] || [ ! -x "$JANUS_SERVER_BIN" ]; then
    if [ -n "${JANUS_BIN:-}" ] && [ -x "$JANUS_BIN" ]; then
        cp "$JANUS_BIN" "$JANUS_SERVER_BIN"
        echo "setup.sh: using prebuilt Janus server $JANUS_BIN"
    elif command -v go >/dev/null 2>&1 && [ -f "$JANUS_REPO/server/go.mod" ]; then
        echo "setup.sh: building Janus server from $JANUS_REPO/server ..."
        (cd "$JANUS_REPO/server" && go build -mod=readonly -o "$JANUS_SERVER_BIN" ./cmd/janus-server)
    elif [ -x "$JANUS_REPO/server/janus-server" ]; then
        cp "$JANUS_REPO/server/janus-server" "$JANUS_SERVER_BIN"
    else
        echo "setup.sh: cannot build Janus server (install Go or set JANUS_BIN)" >&2
        exit 1
    fi
fi
[ -x "$JANUS_SERVER_BIN" ] || { echo "setup.sh: Janus server binary missing: $JANUS_SERVER_BIN" >&2; exit 1; }
echo "setup.sh: Janus server binary ready at $JANUS_SERVER_BIN"

# --- Arremon binary (PEM mode) ----------------------------------------------
if [ "$ARREMON_TLS_MODE" != "pkcs11" ]; then
    if [ ! -x "$ARREMON_BIN" ]; then
        echo "setup.sh: building Arremon core binary ..."
        jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
        make -C "$ARREMON_ROOT" -j"$jobs" >"$LOGS/build-arremon.log" 2>&1 || {
            tail -30 "$LOGS/build-arremon.log" >&2; exit 1;
        }
    fi
    [ -x "$ARREMON_BIN" ] || { echo "setup.sh: Arremon binary missing: $ARREMON_BIN" >&2; exit 1; }
fi

# --- generated demo secrets (never printed; runtime/ is gitignored) ----------
gen_hex32() { python3 -c 'import secrets; print(secrets.token_hex(32))'; }
gen_pass()  { python3 -c 'import secrets; print(secrets.token_urlsafe(18))'; }
gen_pin()   { python3 -c 'import secrets; print(str(secrets.randbelow(90000000) + 10000000))'; }
ensure_secret() {
    file=$1; kind=$2
    if [ ! -s "$file" ]; then
        case "$kind" in
            hex32) gen_hex32 > "$file" ;;
            pass)  gen_pass > "$file" ;;
            pin)   gen_pin > "$file" ;;
        esac
        chmod 600 "$file"
    fi
}
ensure_secret "$COMMAND_SIGNING_KEY_FILE" hex32
ensure_secret "$JWT_SECRET_FILE" hex32
ensure_secret "$AGENT_KEY_MASTER_FILE" hex32
if [ ! -s "$ADMIN_PASSWORD_FILE" ]; then
    if [ -n "${JANUS_ADMIN_PASSWORD:-}" ]; then
        printf '%s\n' "$JANUS_ADMIN_PASSWORD" > "$ADMIN_PASSWORD_FILE"
    else
        gen_pass > "$ADMIN_PASSWORD_FILE"
    fi
    chmod 600 "$ADMIN_PASSWORD_FILE"
fi
ensure_secret "$DB_PASSWORD_FILE" hex32
if [ "$ARREMON_TLS_MODE" = "pkcs11" ]; then
    ensure_secret "$SECRETS/hsm.pin" pin
    ensure_secret "$SECRETS/hsm.so-pin" pin
fi

# --- TLS material ------------------------------------------------------------
if [ "$ARREMON_TLS_MODE" = "pkcs11" ]; then
    sh "$HERE/hsm-setup.sh"
else
    if [ ! -s "$TLS_CERT" ] || [ ! -s "$TLS_KEY" ]; then
        OPENSSL_CLI=/usr/bin/openssl
        [ -x "$OPENSSL_CLI" ] || OPENSSL_CLI=$(command -v openssl)
        echo "setup.sh: generating self-signed TLS certificate for localhost/127.0.0.1 ..."
        "$OPENSSL_CLI" req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
            -keyout "$TLS_KEY" -out "$TLS_CERT" -subj "/CN=localhost" \
            -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1 || {
                "$OPENSSL_CLI" req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
                    -keyout "$TLS_KEY" -out "$TLS_CERT" -subj "/CN=localhost" >/dev/null 2>&1;
            }
        chmod 600 "$TLS_KEY"
        chmod 644 "$TLS_CERT"
    fi
fi
printf '%s\n' "$ARREMON_TLS_MODE" > "$RUNTIME/tls-mode"

# --- Agent gRPC edge mTLS PKI ------------------------------------------------
# Arremon terminates TLS+mTLS for agents (HTTP/2 streaming proxy to loopback
# Janus gRPC). Generate a small demo CA, server cert (SAN localhost/127.0.0.1
# plus JANUS_PUBLIC_HOST when it differs) and one client cert for the agent.
if [ ! -s "$AGENT_CA_CERT" ] || [ ! -s "$AGENT_CA_KEY" ] || \
   [ ! -s "$AGENT_EDGE_CERT" ] || [ ! -s "$AGENT_EDGE_KEY" ] || \
   [ ! -s "$AGENT_CLIENT_CERT" ] || [ ! -s "$AGENT_CLIENT_KEY" ]; then
    OPENSSL_CLI=/usr/bin/openssl
    [ -x "$OPENSSL_CLI" ] || OPENSSL_CLI=$(command -v openssl)
    echo "setup.sh: generating agent gRPC mTLS CA, edge and client certificates ..."
    mkdir -p "$TLS_DIR"
    "$OPENSSL_CLI" req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
        -keyout "$AGENT_CA_KEY" -out "$AGENT_CA_CERT" \
        -subj "/CN=Janus Example Agent CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1 || {
            echo "setup.sh: failed to generate agent CA (OpenSSL with -addext required)" >&2; exit 1; }
    SAN="DNS:localhost,IP:127.0.0.1"
    case "$JANUS_PUBLIC_HOST" in
        ""|127.0.0.1|localhost) ;;
        *[!0-9.]*) SAN="$SAN,DNS:$JANUS_PUBLIC_HOST" ;;
        *) SAN="$SAN,IP:$JANUS_PUBLIC_HOST" ;;
    esac
    "$OPENSSL_CLI" req -newkey rsa:2048 -nodes -sha256 \
        -keyout "$AGENT_EDGE_KEY" -out "$TLS_DIR/agent-edge.csr" \
        -subj "/CN=localhost" >/dev/null 2>&1 || {
            echo "setup.sh: failed to generate agent edge key/csr" >&2; exit 1; }
    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$SAN" > "$TLS_DIR/agent-edge.ext"
    "$OPENSSL_CLI" x509 -req -in "$TLS_DIR/agent-edge.csr" \
        -CA "$AGENT_CA_CERT" -CAkey "$AGENT_CA_KEY" -set_serial 2 \
        -days 365 -sha256 -extfile "$TLS_DIR/agent-edge.ext" \
        -out "$AGENT_EDGE_CERT" >/dev/null 2>&1 || {
            echo "setup.sh: failed to sign agent edge certificate" >&2; exit 1; }
    "$OPENSSL_CLI" req -newkey rsa:2048 -nodes -sha256 \
        -keyout "$AGENT_CLIENT_KEY" -out "$TLS_DIR/agent-client.csr" \
        -subj "/CN=janus-agent" >/dev/null 2>&1 || {
            echo "setup.sh: failed to generate agent client key/csr" >&2; exit 1; }
    printf 'extendedKeyUsage=clientAuth\n' > "$TLS_DIR/agent-client.ext"
    "$OPENSSL_CLI" x509 -req -in "$TLS_DIR/agent-client.csr" \
        -CA "$AGENT_CA_CERT" -CAkey "$AGENT_CA_KEY" -set_serial 3 \
        -days 365 -sha256 -extfile "$TLS_DIR/agent-client.ext" \
        -out "$AGENT_CLIENT_CERT" >/dev/null 2>&1 || {
            echo "setup.sh: failed to sign agent client certificate" >&2; exit 1; }
    rm -f "$TLS_DIR/agent-edge.csr" "$TLS_DIR/agent-edge.ext" \
          "$TLS_DIR/agent-client.csr" "$TLS_DIR/agent-client.ext"
    chmod 600 "$AGENT_CA_KEY" "$AGENT_EDGE_KEY" "$AGENT_CLIENT_KEY"
    chmod 644 "$AGENT_CA_CERT" "$AGENT_EDGE_CERT" "$AGENT_CLIENT_CERT"
fi

if [ "$JANUS_HSM_REQ" = "1" ]; then
    sh "$HERE/janus-hsm-setup.sh"
fi

# --- PostgreSQL --------------------------------------------------------------
if [ -n "${JANUS_DATABASE_URL:-}" ]; then
    printf '%s\n' "$JANUS_DATABASE_URL" > "$DB_URL_FILE"
    chmod 600 "$DB_URL_FILE"
    echo "setup.sh: using external PostgreSQL from JANUS_DATABASE_URL"
else
    command -v docker >/dev/null 2>&1 || {
        echo "setup.sh: docker not found; start PostgreSQL yourself and set JANUS_DATABASE_URL=postgres://janus:<pw>@127.0.0.1:5432/janus?sslmode=disable" >&2
        exit 1
    }
    docker info >/dev/null 2>&1 || { echo "setup.sh: docker daemon is not reachable" >&2; exit 1; }
    DB_PASS=$(cat "$DB_PASSWORD_FILE")
    if docker inspect "$PG_CONTAINER" >/dev/null 2>&1; then
        existing_pw=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$PG_CONTAINER" 2>/dev/null | sed -n 's/^POSTGRES_PASSWORD=//p' | head -1)
        mapped=$(docker port "$PG_CONTAINER" 5432/tcp 2>/dev/null | head -1 || true)
        if [ "$existing_pw" != "$DB_PASS" ] || [ "$mapped" != "127.0.0.1:${PG_PORT}" ]; then
            echo "setup.sh: recreating demo PostgreSQL container (credentials or port changed)"
            docker rm -f "$PG_CONTAINER" >/dev/null 2>&1 || true
        fi
    fi
    if ! docker inspect -f '{{.State.Running}}' "$PG_CONTAINER" 2>/dev/null | grep -q true; then
        if docker inspect "$PG_CONTAINER" >/dev/null 2>&1; then
            echo "setup.sh: restarting PostgreSQL container $PG_CONTAINER ..."
            docker start "$PG_CONTAINER" >/dev/null
        else
            echo "setup.sh: starting PostgreSQL container $PG_CONTAINER on 127.0.0.1:$PG_PORT ..."
            docker run -d --name "$PG_CONTAINER" \
                -e POSTGRES_USER=janus -e POSTGRES_PASSWORD="$DB_PASS" -e POSTGRES_DB=janus \
                -p "127.0.0.1:${PG_PORT}:5432" postgres:16-alpine >/dev/null
        fi
    fi
    i=0
    while [ "$i" -lt 60 ]; do
        if docker exec "$PG_CONTAINER" pg_isready -U janus -d janus >/dev/null 2>&1; then break; fi
        i=$((i + 1)); sleep 0.5
    done
    if [ "$i" -ge 60 ]; then
        echo "setup.sh: PostgreSQL did not become ready (see docker logs $PG_CONTAINER)" >&2
        exit 1
    fi
    printf 'postgres://janus:%s@127.0.0.1:%s/janus?sslmode=disable\n' "$DB_PASS" "$PG_PORT" > "$DB_URL_FILE"
    chmod 600 "$DB_URL_FILE"
fi

# --- sample scan root for the Janus agent -----------------------------------
if [ ! -f "$AGENT_SCAN_ROOT/sample_app.py" ]; then
    cat > "$AGENT_SCAN_ROOT/sample_app.py" <<'EOF'
# Sample source file for the Janus agent to scan. It intentionally references
# legacy cryptography so the dashboard shows real findings after a scan.
import hashlib
import rsa


def legacy_digest(data: bytes) -> bytes:
    return hashlib.md5(data).digest()


def legacy_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)
EOF
fi

python3 "$HERE/render-conf.py"
echo
echo "Janus + Arremon example prepared ($ARREMON_TLS_MODE TLS):"
echo "  Janus repo:     $JANUS_REPO"
echo "  runtime:        $RUNTIME"
echo "  admin password: $ADMIN_PASSWORD_FILE (chmod 600; read it to log in)"
echo "  agent config:   $AGENT_CONFIG"
echo "  next:           sh $EX_ROOT/scripts/start.sh"
