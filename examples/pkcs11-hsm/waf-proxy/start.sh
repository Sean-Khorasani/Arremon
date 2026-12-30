#!/bin/sh
# Start the Arremon WAF reverse proxy between the browser and the webapp.
# Usage: start.sh [active|passive|all]   (default: all)
#   active  : :9443 ECDSA + :9445 ML-DSA-65, mode block (blocks action=block
#             rules, logs/audits alerts for action=alert rules)
#   passive : :9444 ECDSA, mode detect (alerts/logs everything, blocks nothing)
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/../scripts/env.sh"
which=${1:-all}
case "$which" in active|passive|all) ;; *) echo "usage: $0 [active|passive|all]" >&2; exit 2 ;; esac
sh "$HERE/../scripts/render-conf.sh" >/dev/null
[ -x "$ARREMON_BIN" ] || sh "$HERE/../scripts/build-arremon.sh"
mkdir -p "$SOCKET_DIR" 2>/dev/null || true; mkdir -p "$RUNTIME/run" "$RUNTIME/logs" "$RUNTIME/admin"

# Ensure the upstream webapp is running (and therefore TLS certs/setup exist).
if ! curl -fsS --max-time 1 --cacert "$DEMO_CA_CERT" \
    --resolve "$WEB_MANUAL_EC_DOMAIN:$WEB_TLS_PORT_MANUAL_EC:127.0.0.1" \
    "https://$WEB_MANUAL_EC_DOMAIN:$WEB_TLS_PORT_MANUAL_EC/__arremon_health" >/dev/null 2>&1; then
    sh "$EX_ROOT/webapp/start.sh"
fi

start_one() {
    mode=$1
    if [ "$mode" = "active" ]; then
        conf="$RUNTIME/conf/waf-active.conf"; sock="$WAF_ACTIVE_ADMIN"
        port="$WAF_ACTIVE_TLS_PORT"; pidfile="$RUNTIME/run/waf-active.pid"
        link="waf-active"
    else
        conf="$RUNTIME/conf/waf-passive.conf"; sock="$WAF_PASSIVE_ADMIN"
        port="$WAF_PASSIVE_TLS_PORT"; pidfile="$RUNTIME/run/waf-passive.pid"
        link="waf-passive"
    fi
    if [ -S "$sock" ] && [ -x "$ARREMON_BIN" ]; then
        "$ARREMON_BIN" --admin "$sock" quit >/dev/null 2>&1 || true
        sleep 0.2
    fi
    rm -f "$sock"
    setsid nohup "$ARREMON_BIN" "$conf" >"$RUNTIME/logs/$link-stdout.log" 2>&1 </dev/null &
    pid=$!
    echo "$pid" > "$pidfile"
    i=0; ok=0
    while [ "$i" -lt 100 ]; do
        if curl -fsS --max-time 1 --cacert "$DEMO_CA_CERT" \
            --resolve "$WAF_ACTIVE_EC_DOMAIN:$port:127.0.0.1" \
            "https://$WAF_ACTIVE_EC_DOMAIN:$port/__arremon_health" >/dev/null 2>&1; then
            ok=1; break
        fi
        if ! kill -0 "$pid" 2>/dev/null; then break; fi
        i=$((i + 1)); sleep 0.1
    done
    if [ "$ok" != "1" ]; then
        echo "WAF $mode failed to start (see $RUNTIME/logs/$link-stdout.log)" >&2
        tail -20 "$RUNTIME/logs/$link-stdout.log" >&2 || true
        kill "$pid" 2>/dev/null || true
        rm -f "$pidfile"
        return 1
    fi
    echo "WAF $mode up:"
    echo "  URL   : https://$WAF_ACTIVE_EC_DOMAIN:$port/  (curl --cacert $DEMO_CA_CERT --resolve $WAF_ACTIVE_EC_DOMAIN:$port:127.0.0.1 ...)"
    if [ "$mode" = "active" ]; then
        echo "  MLDSA : https://$WAF_MLDSA_DOMAIN:$WAF_MLDSA_TLS_PORT/ (TLS 1.3 ML-DSA-65 key in HSM slot $WAF_MLDSA_TOKEN; use OpenSSL >= 3.5 client)"
    fi
    echo "  admin : $ARREMON_BIN --admin $sock status 0"
    echo "  SOC   : $RUNTIME/logs/$link-alerts.jsonl (audit JSONL), $RUNTIME/logs/$link-access.jsonl (access JSONL)"
}
rc=0
case "$which" in
    active) start_one active || rc=1 ;;
    passive) start_one passive || rc=1 ;;
    all) start_one active || rc=1; start_one passive || rc=1 ;;
esac
exit $rc
