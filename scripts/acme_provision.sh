#!/bin/bash
# ACME (Let's Encrypt) provisioning helper for Arremon.
# Usage: bash scripts/acme_provision.sh <domain> <webroot> <config> <admin_sock>
# Requires: certbot, arremon running with acme_challenge_dir set to <webroot>.
set -euo pipefail
DOMAIN=${1:?domain}
WEBROOT=${2:?webroot}
CONFIG=${3:?config path}
ADMIN_SOCK=${4:?admin socket}
mkdir -p "$WEBROOT"
certbot certonly --webroot -w "$WEBROOT" -d "$DOMAIN" --non-interactive --agree-tos -m admin@$DOMAIN
CERT=/etc/letsencrypt/live/$DOMAIN/fullchain.pem
KEY=/etc/letsencrypt/live/$DOMAIN/privkey.pem
# Update config (best-effort sed) and reload
sed -i "s|^    tls_cert .*|    tls_cert $CERT|" "$CONFIG"
sed -i "s|^    tls_key .*|    tls_key $KEY|" "$CONFIG"
(printf 'reload %s\n' "$CONFIG"; sleep 0.5) | socat - UNIX-CONNECT:"$ADMIN_SOCK" 2>/dev/null || \
  python3 -c "
import socket,time,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.connect('$ADMIN_SOCK')
s.sendall(b'reload $CONFIG\n')
time.sleep(0.5)
print(s.recv(4096).decode())
s.close()
"
echo "ACME provisioning complete for $DOMAIN"
