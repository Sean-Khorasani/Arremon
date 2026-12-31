#!/bin/sh
# Optional PKCS#11 mode: put Arremon's TLS private key in a SoftHSM token and
# issue a local CA-signed server certificate for it. Requires an OpenSSL-backend
# Arremon build and SoftHSM2 + pkcs11-tool (or an existing bundled runtime).
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"

[ -n "${JANUS_REPO:-}" ] && [ -d "$JANUS_REPO" ] || {
    echo "hsm-setup: set JANUS_REPO to the Janus CryptoBOM checkout" >&2; exit 1;
}
mkdir -p "$RUNTIME/bin" "$CONF_DIR" "$LOGS" "$RUN" "$TLS_DIR" "$HSM_DIR/tokens" "$SECRETS" "$SOCK_DIR"
[ -s "$SECRETS/hsm.pin" ] || { echo "hsm-setup: missing $SECRETS/hsm.pin (run scripts/setup.sh)" >&2; exit 1; }

# --- locate SoftHSM2 and pkcs11-tool ----------------------------------------
HSM_LIB_PATH="${SOFTHSM2_LIB:-}"
if [ -z "$HSM_LIB_PATH" ]; then
    for cand in /usr/lib/softhsm/libsofthsm2.so \
                /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so \
                /usr/local/lib/softhsm/libsofthsm2.so \
                "$ARREMON_ROOT/examples/pkcs11-hsm/hsm/runtime/lib/softhsm/libsofthsm2.so"; do
        [ -f "$cand" ] && { HSM_LIB_PATH="$cand"; break; }
    done
fi
[ -n "$HSM_LIB_PATH" ] && [ -f "$HSM_LIB_PATH" ] || {
    echo "hsm-setup: SoftHSM2 library not found (install softhsm2 or set SOFTHSM2_LIB)" >&2; exit 1;
}
HSM_UTIL_BIN="${SOFTHSM2_UTIL:-}"
if [ -z "$HSM_UTIL_BIN" ]; then
    for cand in "$(command -v softhsm2-util 2>/dev/null || true)" \
                "$ARREMON_ROOT/examples/pkcs11-hsm/hsm/runtime/bin/softhsm2-util"; do
        [ -n "$cand" ] && [ -x "$cand" ] && { HSM_UTIL_BIN="$cand"; break; }
    done
fi
[ -n "$HSM_UTIL_BIN" ] && [ -x "$HSM_UTIL_BIN" ] || {
    echo "hsm-setup: softhsm2-util not found (install softhsm2 or set SOFTHSM2_UTIL)" >&2; exit 1;
}
PKCS11_TOOL_BIN="${PKCS11_TOOL:-$(command -v pkcs11-tool 2>/dev/null || true)}"

HSM_TOKEN="${HSM_TOKEN:-arremon-janus-tls}"
HSM_ID="01"
HSM_LABEL="${HSM_LABEL:-arremon-janus-tls-key}"
HSM_PIN_FILE="$SECRETS/hsm.pin"
HSM_SO_PIN_FILE="$SECRETS/hsm.so-pin"
SOFTHSM2_CONF="$HSM_DIR/softhsm2.conf"
export SOFTHSM2_CONF HSM_LIB_PATH HSM_UTIL_BIN HSM_TOKEN HSM_PIN_FILE HSM_SO_PIN_FILE

# If using the bundled runtime library from the sibling example, point the
# loader at its bundled libcrypto as well.
case "$HSM_LIB_PATH" in
    "$ARREMON_ROOT/examples/pkcs11-hsm/hsm/runtime/"*)
        LD_LIBRARY_PATH="$ARREMON_ROOT/examples/pkcs11-hsm/hsm/runtime/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
        export LD_LIBRARY_PATH ;;
esac

cat > "$SOFTHSM2_CONF" <<CONF
directories.tokendir = $HSM_DIR/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
CONF

PIN=$(cat "$HSM_PIN_FILE")
SOPIN=$(cat "$HSM_SO_PIN_FILE")
if ! "$HSM_UTIL_BIN" --show-slots 2>/dev/null | grep -q "Label: *$HSM_TOKEN"; then
    "$HSM_UTIL_BIN" --init-token --free --label "$HSM_TOKEN" \
        --pin "$PIN" --so-pin "$SOPIN" >/dev/null
fi

# --- build the OpenSSL-backend Arremon binary if needed ---------------------
if [ ! -x "$ARREMON_RUN_BIN" ] || [ "${FORCE_REBUILD:-0}" = "1" ]; then
    PREFIX="${ARREMON_OPENSSL_PREFIX:-$HOME/.local/openssl-4.1.1}"
    jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
    if [ -d "$PREFIX/include/openssl" ]; then
        echo "building OpenSSL-backend Arremon -> $ARREMON_RUN_BIN (prefix $PREFIX)"
        set -- TLS_BACKEND=openssl OPENSSL_PREFIX="$PREFIX" TARGET="$ARREMON_RUN_BIN"
    elif [ -d /usr/include/openssl ]; then
        echo "building OpenSSL-backend Arremon -> $ARREMON_RUN_BIN (system OpenSSL)"
        set -- TLS_BACKEND=openssl TARGET="$ARREMON_RUN_BIN"
    else
        echo "hsm-setup: no OpenSSL development headers found; set ARREMON_OPENSSL_PREFIX" >&2
        exit 1
    fi
    if [ ! -x "$ARREMON_RUN_BIN" ] || [ "${FORCE_REBUILD:-0}" = "1" ]; then
        mkdir -p "$(dirname "$ARREMON_RUN_BIN")"
        make -C "$ARREMON_ROOT" -j"$jobs" "$@" >"$LOGS/build-arremon-openssl.log" 2>&1 || {
            tail -40 "$LOGS/build-arremon-openssl.log" >&2; exit 1;
        }
    fi
    # Ensure the pkcs11 module is built (shared module, backend-independent).
    [ -f "$ARREMON_MODULE_DIR/libarremon_mod_pkcs11.so" ] || {
        make -C "$ARREMON_ROOT" -j"$jobs" modules >"$LOGS/build-modules.log" 2>&1 || {
            tail -40 "$LOGS/build-modules.log" >&2; exit 1;
        }
    }
fi
[ -x "$ARREMON_RUN_BIN" ] || { echo "hsm-setup: missing $ARREMON_RUN_BIN" >&2; exit 1; }
[ -f "$ARREMON_MODULE_DIR/libarremon_mod_pkcs11.so" ] || {
    echo "hsm-setup: missing pkcs11 module in $ARREMON_MODULE_DIR (run make modules)" >&2; exit 1;
}

# Loader path for the OpenSSL build when linked against a private prefix.
OPENSSL_LIBDIR="${ARREMON_OPENSSL_PREFIX:-$HOME/.local/openssl-4.1.1}/lib"
if [ -d "$OPENSSL_LIBDIR" ]; then
    LD_LIBRARY_PATH="$OPENSSL_LIBDIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export LD_LIBRARY_PATH
fi
export OPENSSL_CONF="${OPENSSL_CONF:-/dev/null}"

# --- short-lived bootstrap Arremon for PKCS#11 keygen + CSR signing ----------
BS_SOCK="$SOCK_DIR/hsm-bootstrap.sock"
BS_CONF="$CONF_DIR/hsm-bootstrap.conf"
BOOTSTRAP_PORT="${HSM_BOOTSTRAP_PORT:-18449}"
rm -f "$BS_SOCK"
cat > "$BS_CONF" <<CONF
workers 1
admin_listen $BS_SOCK
log_level warn
module_dir $ARREMON_MODULE_DIR
module pkcs11 {
    library $HSM_LIB_PATH
    token $HSM_TOKEN
    pin_file $HSM_PIN_FILE
}
server {
    listen 127.0.0.1:$BOOTSTRAP_PORT
    root $UI_DIR
    index index.html
}
CONF
"$ARREMON_RUN_BIN" "$BS_CONF" >"$LOGS/hsm-bootstrap.log" 2>&1 </dev/null &
BS_PID=$!
cleanup_bs() {
    kill "$BS_PID" 2>/dev/null || true
    wait "$BS_PID" 2>/dev/null || true
    rm -f "$BS_SOCK"
}
trap cleanup_bs EXIT INT TERM
i=0
while [ "$i" -lt 100 ]; do
    [ -S "$BS_SOCK" ] && break
    if ! kill -0 "$BS_PID" 2>/dev/null; then
        echo "hsm-setup: bootstrap Arremon exited (see $LOGS/hsm-bootstrap.log)" >&2
        tail -20 "$LOGS/hsm-bootstrap.log" >&2 || true
        exit 1
    fi
    i=$((i + 1)); sleep 0.1
done
[ -S "$BS_SOCK" ] || { echo "hsm-setup: bootstrap Arremon admin socket did not appear" >&2; exit 1; }

KEY_URI="pkcs11:token=$HSM_TOKEN;id=$HSM_ID"
if ! "$ARREMON_RUN_BIN" --admin "$BS_SOCK" crypto public-key pkcs11 "$KEY_URI" >/dev/null 2>&1; then
    out=$("$ARREMON_RUN_BIN" --admin "$BS_SOCK" crypto keygen pkcs11 "$KEY_URI;label=$HSM_LABEL" EC-P256 2>&1)
    case "$out" in
        OK*) echo "generated PKCS#11 TLS key in SoftHSM token $HSM_TOKEN" ;;
        *) echo "hsm-setup: keygen failed: $out" >&2; exit 1 ;;
    esac
fi

CSR_PEM="$TLS_DIR/hsm-server.csr"
CSR_DER="$TLS_DIR/hsm-server.csr.der"
python3 "$HERE/hsm-make-csr.py" --admin "$BS_SOCK" --uri "$KEY_URI" \
    --cn localhost --dns localhost --dns localhost.localdomain --ip 127.0.0.1 \
    --out-der "$CSR_DER" --out-pem "$CSR_PEM"

# --- local demo CA + leaf certificate (system OpenSSL CLI) ------------------
OPENSSL_CLI=/usr/bin/openssl
[ -x "$OPENSSL_CLI" ] || OPENSSL_CLI=$(command -v openssl)
CA_DIR="$HSM_DIR/demo-ca"
mkdir -p "$CA_DIR"
if [ ! -s "$CA_DIR/ca.crt" ] || [ ! -s "$CA_DIR/ca.key" ]; then
    "$OPENSSL_CLI" req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
        -keyout "$CA_DIR/ca.key" -out "$CA_DIR/ca.crt" \
        -subj "/CN=Arremon Janus Example Demo CA" >/dev/null 2>&1
    chmod 600 "$CA_DIR/ca.key"
fi
cat > "$CA_DIR/leaf.ext" <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, DNS:localhost.localdomain, IP:127.0.0.1
EOF
"$OPENSSL_CLI" x509 -req -in "$CSR_PEM" -CA "$CA_DIR/ca.crt" -CAkey "$CA_DIR/ca.key" \
    -CAcreateserial -days 365 -sha256 -extfile "$CA_DIR/leaf.ext" \
    -out "$TLS_DIR/hsm-server.crt" >/dev/null 2>&1
cp "$CA_DIR/ca.crt" "$TLS_DIR/hsm-ca.crt"
chmod 644 "$TLS_DIR/hsm-server.crt" "$TLS_DIR/hsm-ca.crt"
"$OPENSSL_CLI" verify -CAfile "$TLS_DIR/hsm-ca.crt" "$TLS_DIR/hsm-server.crt" >/dev/null

# Persist metadata used by render-conf.py and runtime scripts.
printf '%s\n' "$HSM_LIB_PATH" > "$HSM_DIR/library"
printf '%s\n' "$HSM_TOKEN" > "$HSM_DIR/token"
printf '%s\n' "$KEY_URI" > "$HSM_DIR/tls-key.uri"
chmod 600 "$HSM_DIR/tls-key.uri"
echo "hsm-setup: TLS key $KEY_URI, cert $TLS_DIR/hsm-server.crt, CA $TLS_DIR/hsm-ca.crt"
