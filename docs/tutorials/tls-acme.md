# TLS and ACME Certificates

## Goal

Serve HTTPS with Arremon and obtain/renew certificates over ACME HTTP-01,
using either the built-in `--acme-issue` client or the background `acme`
module, then rotate certificates without dropping connections.

## Prerequisites

- An **OpenSSL build** of Arremon. The built-in ACME client and `acme` module
  are OpenSSL-only:

  ```sh
  make TLS_BACKEND=openssl
  # or with a custom OpenSSL prefix:
  make TLS_BACKEND=openssl OPENSSL_PREFIX=/path/to/openssl
  ./arremon --tls-features
  ```

- A domain whose DNS points to the server, with inbound port 80 reachable
  from the ACME CA.
- Write access to the challenge webroot and certificate/key directories.
- For the module path: `make modules` and a `module_dir` (or `MF_MODULE_DIR`).
- Root/sudo if binding port 80/443.

## 1. Serve HTTP-01 challenges

A minimal config listening on port 80 and serving challenges from a webroot:

```nginx
# /etc/arremon/arremon.conf
workers 1
admin_listen /run/arremon/admin.sock
acme_renew_hook "systemctl reload arremon"

server {
    listen 0.0.0.0:80
    server_name example.com
    root /var/www/example
    acme_challenge_dir /var/www/acme
}
```

`acme_challenge_dir` serves `/.well-known/acme-challenge/<token>` from
`<webroot>/<token>`. Do not put a catch-all `redirect` on this site, because
redirects are applied before static dispatch; keep port 80 available for
validation.

```sh
sudo install -d /var/www/acme /etc/arremon
arremon -t /etc/arremon/arremon.conf
sudo arremon /etc/arremon/arremon.conf
```

## 2a. Issue once with `--acme-issue`

With Arremon running on the CA’s validation port and serving the same
webroot, run:

```sh
./arremon --acme-issue \
  https://acme-v02.api.letsencrypt.org/directory \
  example.com /var/www/acme \
  /etc/arremon/cert.pem /etc/arremon/key.pem \
  /etc/arremon/account-key.pem
```

The client registers an ECDSA P-256 account key (persisted at the optional
last argument, default `<cert-out>.account.pem`), creates an order, writes the
HTTP-01 key authorization into the webroot, polls the challenge, finalizes
with a fresh P-256 CSR, and writes the PEM chain and key. Protections:

- Use a staging CA directory while testing to avoid rate limits.
- `MF_ACME_INSECURE=1` skips TLS verification — **only** for local test CAs.
- `MF_ACME_CA=/path/bundle.pem` trusts a private CA bundle instead.

You can also use certbot/lego/acme.sh in webroot mode with
`acme_challenge_dir /var/www/acme`; [`scripts/acme_provision.sh`](../../scripts/acme_provision.sh)
wraps a certbot webroot run and reloads the config.

## 2b. Automatic issuance/renewal with the `acme` module

Build modules (`make modules`) and configure a background job. Each
`module acme { ... }` block runs independently; repeat blocks for multiple
domains.

```nginx
module_dir /usr/local/lib/arremon/modules

module acme {
    directory https://acme-v02.api.letsencrypt.org/directory
    domain example.com
    webroot /var/www/acme
    cert /etc/arremon/cert.pem
    key /etc/arremon/key.pem
    account_key /etc/arremon/account.pem
    delay_ms 500
    renew_interval_s 86400
}

server {
    listen 0.0.0.0:80
    server_name example.com
    acme_challenge_dir /var/www/acme
}
```

Omit `key` and set `key_provider`/`key_uri`/`key_alg` when the key is held in
a PKCS#11 HSM (see [PKCS#11/HSM](pkcs11-hsm.md)). The module supports
HTTP-01 only; DNS-01 and TLS-ALPN-01 are not part of it. For local Pebble
tests use `insecure 1` and `ca_file` only in test setups.

## 3. Enable HTTPS and rotation

Once `cert.pem`/`key.pem` exist, add the HTTPS site (or replace the HTTP site
with both listeners):

```nginx
server {
    tls_listen 0.0.0.0:443
    server_name example.com
    root /var/www/example
    index index.html
    tls_cert /etc/arremon/cert.pem
    tls_key /etc/arremon/key.pem
    tls_min_version 1.2
}
```

Certificates may be leaf plus chain PEM. Keep the key mode `0600` and readable
by the process. When the first site’s `tls_cert` mtime changes, the master’s
watcher (checks every 60 seconds) triggers a zero-downtime configuration
reload and runs `acme_renew_hook` if configured. You can also replace files
and run `arremon reload` explicitly. Existing connections are not interrupted.

## Verification

```sh
curl -i https://example.com/
curl -s http://example.com/.well-known/acme-challenge/test-token
openssl s_client -connect example.com:443 -servername example.com </dev/null | head
arremon --admin /run/arremon/admin.sock acme list
arremon --admin /run/arremon/admin.sock acme clear
arremon --admin /run/arremon/admin.sock reload
```

Check the served expiry with:

```sh
openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates
```

## Troubleshooting

- **Challenge returns 404 or redirect**: confirm the site listens on the port
  the CA validates (usually 80), `acme_challenge_dir` points at the exact
  webroot the client writes to, and no catch-all `redirect` intercepts the
  path.
- **Validation fails behind a proxy/CDN**: the CA must reach this server on
  port 80 directly.
- **Permission errors**: the process/user writing tokens and reading the key
  needs access; keys should stay readable only by the service.
- **`arremon -t` rejects the config**: check `tls_cert`/`tls_key` paths exist
  and match the build’s TLS capabilities; `--tls-features` shows backend flags.
- **Renewal not reloaded**: the watcher covers the first site’s `tls_cert`
  file; verify the path points at the renewed file, or call `arremon reload`
  from your deploy hook. `SIGHUP` only reopens logs and does not reload config.
- **Hook does not run**: `acme_renew_hook` is global-only and run through
  `/bin/sh -c`; quote multi-word commands.

## Related

- [ACME and PKI details](../ACME.md)
- [Configuration reference](../CONFIG.md)
- [PKCS#11 / HSM keys](pkcs11-hsm.md)
- [systemd operations](systemd-operations.md)
- [`scripts/acme_provision.sh`](../../scripts/acme_provision.sh)
- [PKCS#11/HSM + local ACME example](../../examples/pkcs11-hsm/README.md)
