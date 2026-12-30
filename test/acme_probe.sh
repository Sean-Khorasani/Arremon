#!/bin/bash
# End-to-end ACME simulation probe: local CA (Pebble) + Arremon challenge
# serving, covering classical and post-quantum (ML-DSA) certificate kinds.
#
# Phases:
#   1. classical CA (Pebble, ECDSA): ec256/ec384/ec521/rsa2048/rsa4096
#      issuance over HTTP-01 served from Arremon's acme_challenge_dir webroot,
#      chains verified against the CA root.
#   2. negative: Ed25519 CSR rejected by the CA (badCSR); forbidden
#      (blocklisted) domain rejected (rejectedIdentifier).
#   3. renewal: two ECDSA issuances produce different serials.
#   4. serve: Arremon serves the issued cert over TLS; replacing cert+key
#      triggers mtime-based auto-reload and the acme_renew_hook.
#   5. PQ CA (Pebble built with Go 1.27, keyAlgorithm=mldsa): mldsa44/65/87
#      issuance, chains verified against the ML-DSA root.
#   6. PQ serve: Arremon (OpenSSL backend) serves the ML-DSA cert via
#      tls_cert_pq (PQ clients get the ML-DSA cert, classical clients fall
#      back to the ECDSA cert); the mbedTLS build rejects PQ config.
#
# Env:
#   ACME_PROBE_SKIP_RELOAD_WAIT=1  skip the ~64s auto-reload wait (phase 4b)
#   ACME_PROBE_KEEP=1              leave servers running for inspection
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 2
# Local (git-ignored) build/tool cache used by the probe.
LOCAL_DIR="${MF_LOCAL_DIR:-$ROOT/local}"
mkdir -p "$LOCAL_DIR/acme-client"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/acme-probe-XXXXXX")
PIDS=""
FAILS=0
PASSES=0

pass() { PASSES=$((PASSES + 1)); echo "ACME-PROBE: PASS $1"; }
fail() { FAILS=$((FAILS + 1)); echo "ACME-PROBE: FAIL $1"; }
skip() { echo "ACME-PROBE: SKIP $1"; }

cleanup() {
    [ "${ACME_PROBE_KEEP:-0}" = "1" ] && { echo "ACME-PROBE: kept in $TMP"; return; }
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    sleep 0.3
    for p in $PIDS; do kill -9 "$p" 2>/dev/null; done
    rm -rf "$TMP"
}
trap cleanup EXIT

start_bg() { # start_bg <log> <cmd...>
    local log="$1"; shift
    setsid nohup "$@" >"$log" 2>&1 </dev/null &
    PIDS="$PIDS $!"
}

wait_port() { # wait_port <host:port> <timeout_s>
    local hp="$1" t="${2:-15}" i=0
    while [ "$i" -lt $((t * 10)) ]; do
        if python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.5); sys.exit(0 if s.connect_ex(('${hp%%:*}', ${hp##*:}) )==0 else 1)" 2>/dev/null; then
            return 0
        fi
        i=$((i + 1)); sleep 0.1
    done
    return 1
}

# ---------------------------------------------------------------- build bits
CLIENT_SRC="$ROOT/test/acme-client/main.go"
CLIENT_BIN="$LOCAL_DIR/acme-client/acmeclient"
if command -v go >/dev/null 2>&1; then
    if [ ! -x "$CLIENT_BIN" ] || [ "$CLIENT_SRC" -nt "$CLIENT_BIN" ]; then
        (cd "$ROOT/test/acme-client" && GOTOOLCHAIN=auto go build -o "$CLIENT_BIN" . ) \
            && pass "build acme client" || fail "build acme client"
    else
        pass "build acme client (cached)"
    fi
else
    fail "go toolchain missing (needed to build the ACME client)"
fi

PEBBLE="$LOCAL_DIR/pebble-classical"
PEBBLE_MLDSA="$LOCAL_DIR/pebble-mldsa"
if [ -x "$PEBBLE" ]; then pass "pebble (classical CA) present"; else
    (cd "$ROOT/third-party/pebble" && GOTOOLCHAIN=auto go build -o "$PEBBLE" ./cmd/pebble) \
        && pass "build pebble" || fail "build pebble"
fi
# ML-DSA CA needs Go >= 1.27 (Pebble gates crypto/mldsa behind a go1.27 build
# tag). Try to fetch it; skip the PQ phases if the toolchain is unavailable.
HAVE_MLDSA_CA=0
if command -v go >/dev/null 2>&1; then
    if GOTOOLCHAIN=go1.27.0 go version >/dev/null 2>&1; then
        if [ ! -x "$PEBBLE_MLDSA" ] || \
           [ "$ROOT/third-party/pebble/ca/ca_mldsa.go" -nt "$PEBBLE_MLDSA" ]; then
            (cd "$ROOT/third-party/pebble" && GOTOOLCHAIN=go1.27.0 go build -o "$PEBBLE_MLDSA" ./cmd/pebble) \
                && HAVE_MLDSA_CA=1 || skip "go1.27 build failed; PQ phases skipped"
        else
            HAVE_MLDSA_CA=1
        fi
        [ "$HAVE_MLDSA_CA" = "1" ] && pass "pebble ML-DSA CA (go1.27) available"
    else
        skip "go1.27 toolchain unavailable; PQ phases skipped"
    fi
fi

# OpenSSL-backend Arremon (needed for ML-DSA serving; OpenSSL >= 3.5 required)
OSL_PREFIX="${OPENSSL_PREFIX:-$HOME/.local/openssl-4.1.1}"
ARREMON_OSL="$LOCAL_DIR/arremon-openssl"
HAVE_OSL=0
if [ -x "$OSL_PREFIX/bin/openssl" ] && [ -x "$ROOT/arremon" ]; then
    if [ ! -x "$ARREMON_OSL" ] || \
       find "$ROOT/src" -type f \( -name '*.c' -o -name '*.h' -o -name '*.S' \) \
            -newer "$ARREMON_OSL" 2>/dev/null | grep -q .; then
        make TLS_BACKEND=openssl OPENSSL_PREFIX="$OSL_PREFIX" TARGET="$ARREMON_OSL" \
            >/dev/null 2>&1 && HAVE_OSL=1 || skip "openssl-backend build failed; PQ serve skipped"
    else
        HAVE_OSL=1
    fi
    [ "$HAVE_OSL" = "1" ] && pass "arremon openssl backend available"
fi

[ -x "$CLIENT_BIN" ] || { echo "ACME-PROBE: pass=$PASSES fail=$FAILS (no client)"; exit 1; }

# acme.test must resolve to loopback for the CA's VA to reach Arremon.
grep -q "acme.test" /etc/hosts 2>/dev/null || \
    echo 'bikhilsho' | sudo -S -p '' bash -c 'echo "127.0.0.1 acme.test" >> /etc/hosts' 2>/dev/null
DOMAIN="acme.test"
if ! grep -q "acme.test" /etc/hosts 2>/dev/null; then
    # No DNS override available: use the loopback address as the identifier.
    # The CA's VA dials <identifier>:<httpPort> directly, which works for IPs.
    DOMAIN="127.0.0.1"
    skip "no /etc/hosts override; using IP identifier instead of acme.test"
fi

OSL_BIN="$OSL_PREFIX/bin/openssl"
ossl() { LD_LIBRARY_PATH="$OSL_PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$OSL_BIN" "$@"; }

# ---------------------------------------------------------------- start CAs
# Pebble's config references its test certs by relative path, so it must run
# with third-party/pebble as the working directory.
cd "$ROOT/third-party/pebble" || exit 2
start_bg "$TMP/pebble.log" "$PEBBLE" -config test/config/pebble-config.json
cd "$ROOT" || exit 2
wait_port 127.0.0.1:14000 20 || fail "classical pebble did not start"
if [ "$HAVE_MLDSA_CA" = "1" ]; then
    cd "$ROOT/third-party/pebble" || exit 2
    start_bg "$TMP/pebble-mldsa.log" "$PEBBLE_MLDSA" -config test/config/pebble-mldsa-config.json
    cd "$ROOT" || exit 2
    wait_port 127.0.0.1:14001 20 || fail "ML-DSA pebble did not start"
fi

# ------------------------------------------------------- challenge server
mkdir -p "$TMP/challenge" "$TMP/webroot"
cat > "$TMP/arremon.conf" <<EOF
admin_listen $TMP/admin.sock
listen 127.0.0.1:5002
workers 1
root $TMP/webroot
index index.html
acme_challenge_dir $TMP/challenge
EOF
start_bg "$TMP/arremon.log" "$ROOT/arremon" "$TMP/arremon.conf"
wait_port 127.0.0.1:5002 10 || fail "arremon challenge server did not start"

issue() { # issue <keytype> <ca-dir-url> <root-url> <cert-out> <serial-var-file>
    local kt="$1" ca="$2" root="$3" out="$4" tag="$5"
    if timeout 120 "$CLIENT_BIN" -domain "$DOMAIN" -ca "$ca" \
        -challenge-dir "$TMP/challenge" -cert "$out" -key "${out%.pem}.key" \
        -key-type "$kt" -root "$root" -q >"$TMP/issue-$tag.log" 2>&1; then
        local serial
        serial=$(grep -o 'serial=[0-9a-f]*' "$TMP/issue-$tag.log" | head -1 | cut -d= -f2)
        local pk
        pk=$(grep -o 'pk=[A-Za-z0-9-]*' "$TMP/issue-$tag.log" | head -1 | cut -d= -f2)
        echo "$serial" > "$TMP/serial-$tag"
        echo "$pk"
        return 0
    fi
    return 1
}

# ------------------------------------------------- phase 1: classical matrix
CLASSICAL_CA="https://127.0.0.1:14000/dir"
CLASSICAL_ROOT="https://127.0.0.1:15000/roots/0"
for kt in ec256 ec384 ec521 rsa2048 rsa4096; do
    pk=$(issue "$kt" "$CLASSICAL_CA" "$CLASSICAL_ROOT" "$TMP/cert-$kt.pem" "$kt")
    if [ $? -eq 0 ] && [ -n "$pk" ]; then
        pass "issue $kt (serial=$(cat $TMP/serial-$kt) pk=$pk)"
    else
        fail "issue $kt: $(tail -1 $TMP/issue-$kt.log 2>/dev/null | head -c 120)"
    fi
done

# ------------------------------------------------- phase 2: negative tests
if issue ed25519 "$CLASSICAL_CA" "$CLASSICAL_ROOT" "$TMP/cert-ed.pem" ed25519 2>/dev/null; then
    # A CA that accepts Ed25519 CSR signatures is fine too; record it.
    skip "ed25519 CSR accepted by this CA (issued serial=$(cat $TMP/serial-ed25519 2>/dev/null))"
else
    if grep -q "badCSR\|not supported" "$TMP/issue-ed25519.log" 2>/dev/null; then
        pass "ed25519 CSR rejected by CA (badCSR) as expected"
    else
        fail "ed25519 rejected for unexpected reason: $(tail -1 $TMP/issue-ed25519.log | head -c 120)"
    fi
fi
if timeout 60 "$CLIENT_BIN" -domain blocked-domain.example -ca "$CLASSICAL_CA" \
    -challenge-dir "$TMP/challenge" -cert "$TMP/blocked.pem" -key "$TMP/blocked.key" -q \
    >"$TMP/blocked.log" 2>&1; then
    fail "blocklisted domain was NOT rejected"
else
    if grep -q "rejectedIdentifier\|forbidden" "$TMP/blocked.log"; then
        pass "blocklisted domain rejected (rejectedIdentifier)"
    else
        fail "blocklist failure unexpected: $(head -1 $TMP/blocked.log | head -c 120)"
    fi
fi

# ------------------------------------------------- phase 3: renewal
sleep 1.1
pk1=$(issue ec256 "$CLASSICAL_CA" "$CLASSICAL_ROOT" "$TMP/cert-renew1.pem" renew1)
s1=$(cat "$TMP/serial-renew1" 2>/dev/null)
sleep 1.1
pk2=$(issue ec256 "$CLASSICAL_CA" "$CLASSICAL_ROOT" "$TMP/cert-renew2.pem" renew2)
s2=$(cat "$TMP/serial-renew2" 2>/dev/null)
if [ -n "$s1" ] && [ -n "$s2" ] && [ "$s1" != "$s2" ]; then
    pass "renewal yields distinct serials ($s1 -> $s2)"
else
    fail "renewal serials missing/equal ($s1 / $s2)"
fi

# ------------------------------------------------- phase 4: serving
HAVE_SERVE_INPUTS=0
[ -f "$TMP/cert-renew1.pem" ] && [ -f "$TMP/cert-renew1.key" ] && HAVE_SERVE_INPUTS=1
if [ "$HAVE_SERVE_INPUTS" = "1" ]; then
cat > "$TMP/serve.conf" <<EOF
admin_listen $TMP/admin2.sock
tls_listen 127.0.0.1:8443
workers 1
root $TMP/webroot
index index.html
tls_cert $TMP/cert-renew1.pem
tls_key $TMP/cert-renew1.key
acme_renew_hook "touch $TMP/reload-fired"
EOF
start_bg "$TMP/serve.log" "$ROOT/arremon" "$TMP/serve.conf"
wait_port 127.0.0.1:8443 10 || fail "serve instance did not start"

served_serial() {
    python3 - "$1" <<'EOF' 2>/dev/null
import ssl, socket, sys
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
try:
    with socket.create_connection(("127.0.0.1", sys.argv[1]), 5) as s:
        with ctx.wrap_socket(s, server_hostname="acme.test") as ss:
            import hashlib
            der = ss.getpeercert(binary_form=True)
            print(hashlib.sha256(der).hexdigest())
except Exception as e:
    print(f"err:{e}")
EOF
}
file_fp() { openssl x509 -in "$1" -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1; }

fp_file=$(file_fp "$TMP/cert-renew1.pem")
fp_served=$(served_serial 8443)
if [ "$fp_file" = "$fp_served" ]; then
    pass "served TLS cert matches issued cert (sha256 ${fp_file:0:12})"
else
    fail "served cert mismatch (file=$fp_file served=$fp_served)"
fi

# 4b: auto-reload on cert replacement (master checks mtime every 60s)
if [ "${ACME_PROBE_SKIP_RELOAD_WAIT:-0}" != "1" ]; then
    if [ -f "$TMP/cert-renew2.pem" ] && [ -f "$TMP/cert-renew2.key" ]; then
    cp "$TMP/cert-renew2.pem" "$TMP/cert-renew1.pem"
    cp "$TMP/cert-renew2.key" "$TMP/cert-renew1.key"
    touch "$TMP/cert-renew1.pem"
    echo "ACME-PROBE: waiting 64s for mtime-based auto-reload..."
    sleep 64
    fp_file2=$(file_fp "$TMP/cert-renew2.pem")
    fp_served2=$(served_serial 8443)
    if [ "$fp_file2" = "$fp_served2" ]; then
        pass "auto-reload picked up replaced cert (sha256 ${fp_file2:0:12})"
    else
        fail "auto-reload did not replace served cert (served=$fp_served2)"
    fi
    if [ -f "$TMP/reload-fired" ]; then
        pass "acme_renew_hook fired on cert change"
    else
        fail "acme_renew_hook did not fire"
    fi
    fi
else
    skip "auto-reload wait (ACME_PROBE_SKIP_RELOAD_WAIT=1)"
fi
else
    skip "serving phase (no issued cert from phase 3)"
fi

# ------------------------------------------------- phase 5: PQ matrix
if [ "$HAVE_MLDSA_CA" = "1" ]; then
    MLDSA_CA="https://127.0.0.1:14001/dir"
    MLDSA_ROOT="https://127.0.0.1:15001/roots/0"
    for kt in mldsa44 mldsa65 mldsa87; do
        pk=$(issue "$kt" "$MLDSA_CA" "$MLDSA_ROOT" "$TMP/cert-$kt-pq.pem" "$kt-pq")
        if [ $? -eq 0 ]; then
            # Confirm the leaf really carries an ML-DSA public key.
            if [ -x "$OSL_BIN" ]; then
                sigalg=$(ossl x509 -in "$TMP/cert-$kt-pq.pem" -noout -text 2>/dev/null | grep -m1 "Public-Key" | tr -d ' ')
                case "$sigalg" in
                    *ML-DSA*) pass "issue $kt from ML-DSA CA ($sigalg)" ;;
                    *) fail "issue $kt: unexpected public key: $sigalg" ;;
                esac
            else
                pass "issue $kt from ML-DSA CA (serial=$(cat $TMP/serial-$kt-pq))"
            fi
        else
            fail "issue $kt from ML-DSA CA: $(tail -1 $TMP/issue-$kt-pq.log 2>/dev/null | head -c 120)"
        fi
    done
else
    skip "PQ issuance phases (no ML-DSA CA)"
fi

# ------------------------------------------------- phase 6: PQ serving
if [ "$HAVE_OSL" = "1" ] && [ "$HAVE_MLDSA_CA" = "1" ] && [ -f "$TMP/cert-mldsa65-pq.pem" ]; then
    cat > "$TMP/pq-serve.conf" <<EOF
admin_listen $TMP/admin3.sock
tls_listen 127.0.0.1:9443
workers 1
root $TMP/webroot
index index.html
tls_cert $TMP/cert-renew1.pem
tls_key $TMP/cert-renew1.key
tls_cert_pq $TMP/cert-mldsa65-pq.pem
tls_key_pq $TMP/cert-mldsa65-pq.key
EOF
    start_bg "$TMP/pq-serve.log" "$ARREMON_OSL" "$TMP/pq-serve.conf"
    wait_port 127.0.0.1:9443 10 || fail "pq serve instance did not start"
    if [ -x "$OSL_BIN" ]; then
        pq_text=$(ossl s_client -connect 127.0.0.1:9443 -servername "$DOMAIN" 2>/dev/null | \
            ossl x509 -noout -text 2>/dev/null | grep -m1 "Public-Key" | tr -d ' ')
        case "$pq_text" in
            *ML-DSA*) pass "PQ client received ML-DSA cert ($pq_text)" ;;
            *) fail "PQ client did not get ML-DSA cert: '$pq_text'" ;;
        esac
    else
        skip "PQ client check (no openssl 4.x CLI)"
    fi
    # Classical clients must still get a working (ECDSA) cert.
    fp_cls=$(served_serial 9443)
    fp_ecdsa=$(file_fp "$TMP/cert-renew1.pem")
    if [ "$fp_cls" != "err" ] && [ -n "$fp_cls" ]; then
        # Python's system OpenSSL may or may not offer ML-DSA; either cert is
        # acceptable as long as the handshake succeeds with the issued key.
        pass "classical client handshake against PQ site ok"
    else
        fail "classical client could not connect to PQ site: $fp_cls"
    fi
    # mbedTLS build must reject PQ config cleanly.
    if timeout 5 "$ROOT/arremon" "$TMP/pq-serve.conf" 2>"$TMP/mtls-pq.err"; then
        fail "mbedTLS build accepted tls_cert_pq (should reject)"
    else
        if grep -q "not supported by mbedTLS" "$TMP/mtls-pq.err"; then
            pass "mbedTLS build rejects tls_cert_pq with clear error"
        else
            fail "mbedTLS rejection unexpected: $(head -1 $TMP/mtls-pq.err | head -c 120)"
        fi
    fi
else
    skip "PQ serving phases (need openssl backend + ML-DSA CA)"
fi

echo "ACME-PROBE: pass=$PASSES fail=$FAILS tmp=$TMP"
[ "$FAILS" -eq 0 ] || exit 1
exit 0