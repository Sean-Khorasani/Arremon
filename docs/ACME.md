# ACME Certificates and PKI

Arremon provides server-side support for obtaining and rotating certificates
with any RFC 8555 client (certbot, lego, acme.sh, step-ca and similar), and
OpenSSL builds include a built-in ACME HTTP-01 client:

1. **HTTP-01 challenge serving** at `/.well-known/acme-challenge/<token>`,
2. **zero-downtime certificate reload** when the certificate file changes,
3. an optional **renewal hook** command.

## Built-in ACME client (`--acme-issue`)

OpenSSL builds include a self-contained RFC 8555 client:

```sh
./arremon --acme-issue <directory-url> <domain> <challenge-webroot> \
         <cert-out> <key-out> [account-key.pem]
```

The client registers an ECDSA P-256 account (key persisted in
`account-key.pem`, default `<cert-out>.account.pem`), creates an order,
writes the HTTP-01 key authorization into `<challenge-webroot>/<token>`
(point `acme_challenge_dir` at that directory with Arremon running on the CA's
validation port), responds to the challenge, polls the authorization,
finalizes with a freshly generated P-256 CSR and writes the PEM certificate
chain and private key. Set `MF_ACME_INSECURE=1` only for local test CAs or
`MF_ACME_CA=<bundle.pem>` to trust a private CA.

## Module-driven issuance and renewal (`module acme`)

OpenSSL builds also load the `acme` module, which runs one or more background
HTTP-01 jobs and writes certificate chains and keys (remote/HSM keys are
supported):

```nginx
module acme {
    directory https://acme-v02.api.letsencrypt.org/directory
    domain example.com
    webroot /var/www/acme
    cert /etc/arremon/cert.pem
    key /etc/arremon/key.pem            # omit when key_provider is set
    key_provider pkcs11                # optional HSM/provider-held key
    key_uri pkcs11:token=web-acme-ec;id=02
    key_alg EC-P256                    # EC-P256/EC-P384 or ML-DSA-44/65/87
    account_key /etc/arremon/account.pem
    delay_ms 500
    renew_interval_s 86400             # 0 = issue once
}
```

* Repeat `module acme { ... }` blocks (global or per-site) to run independent
  orders/domains concurrently (each with its own domain, webroot, cert and
  key/key_provider).
* With `key_provider` + `key_uri` + `key_alg`, the CSR is built and signed
  through the generic crypto provider API (`crypto_public_key`,
  `crypto_sign_hex`): ECDSA `ECDSA-RAW` + SHA-256/384, or raw ML-DSA for
  ML-DSA-44/65/87. Private keys never leave the token/HSM. ECDSA/ML-DSA HSM
  keys are demonstrated end-to-end in
  [`examples/pkcs11-hsm/`](../examples/pkcs11-hsm/README.md) with a local
  Pebble demo CA, X.509 import into SoftHSM (same CKA_ID) and automatic
  renewal via `acme_renew_hook`.
* When the ACME CA returns an already-valid authorization during renewal
  (some CAs reuse authorizations per identifier), the client skips
  re-solving the challenge and proceeds to finalize. Use distinct domains for
  concurrent jobs on a local test CA to avoid authorization-state races.
* Certificate changes are picked up by the master's mtime watcher (zero-
  downtime reload + `acme_renew_hook`); the example uses the hook to import
  renewed certificates into the HSM as `CKO_CERTIFICATE` objects with matching
  CKA_IDs.

## Serving HTTP-01 challenges

Two per-site mechanisms are available:

| Directive | Behavior |
|---|---|
| `acme_challenge <token> <keyauth>` | Pre-registers a key authorization (repeatable, up to 8 per site). Requests for `/.well-known/acme-challenge/<token>` receive `200 OK`, `Content-Type: text/plain` and the key authorization as the body (`HEAD` sends headers only). |
| `acme_challenge_dir <path>` | Serves `/.well-known/acme-challenge/<token>` from the file `<path>/<token>`. Relative paths resolve against the configuration file’s directory. This is the webroot mode used by certbot and the probe. |

The in-memory list takes precedence for matching tokens; otherwise the
challenge directory is used when configured. The admin socket exposes:

```sh
./arremon acme list          # site, token, used flag for registered challenges
./arremon acme clear         # forget all registered challenges
./arremon cache flush [site] # flush the static cache
```

When `admin_token` is configured, prefix commands with `token <secret> `,
for example `./arremon --admin /run/arremon-admin.sock token s3cret acme list`.

A site that answers challenges over plain HTTP must listen on port 80 (or
the port the CA validates); `redirect` is applied before static dispatch, so
do not put a catch-all redirect on the site that serves challenges unless
`/.well-known/acme-challenge/` is excluded upstream.

## Certificate reload and renewal hook

The master checks the first site’s `tls_cert` file mtime every 60 seconds.
When the mtime changes it:

- triggers a zero-downtime configuration reload (workers load the new
  certificate chain and key into a fresh TLS context), and
- runs the global `acme_renew_hook "command"` once, if configured.

The hook is run with `/bin/sh -c`; quote multi-word commands in the config:

```nginx
acme_renew_hook "systemctl reload arremon"
```

You can also reload explicitly after replacing files (`./arremon reload`), and
new certificates take effect for new connections without interrupting
existing ones. `SIGHUP` only reopens the log file; it does not reload
configuration.

## Production workflow

A minimal webroot setup with certbot:

```nginx
# /etc/arremon/arremon.conf
acme_renew_hook "systemctl reload arremon" # optional notification hook

server {
    listen 0.0.0.0:80
    server_name example.com
    root /var/www/example
    acme_challenge_dir /var/www/acme      # certbot writes tokens here
}

server {
    listen 0.0.0.0:443
    tls_listen 0.0.0.0:443
    server_name example.com
    root /var/www/example
    tls_cert /etc/letsencrypt/live/example.com/fullchain.pem
    tls_key  /etc/letsencrypt/live/example.com/privkey.pem
}
```

`scripts/acme_provision.sh` wraps the common path:

```sh
bash scripts/acme_provision.sh example.com /var/www/acme \
     /etc/arremon/arremon.conf /run/arremon-admin.sock
```

It runs `certbot certonly --webroot -w <webroot> -d <domain>`, points the
config’s `tls_cert`/`tls_key` lines at `/etc/letsencrypt/live/<domain>/...`
and sends `reload` to the admin socket. Adjust the script (or use certbot’s
own `--deploy-hook "./arremon reload"`) for non-standard certificate paths.

## Local ACME and PKI simulation

`test/acme_probe.sh` exercises the complete path against local test CAs
without contacting public ACME servers. It uses:

- **Pebble** (`third-party/pebble`, a local test ACME CA) in classical ECDSA
  mode on `127.0.0.1:14000` (management `:15000`) and, when built with Go
  1.27, an ML-DSA CA on `127.0.0.1:14001` (management `:15001`);
- **`test/acme-client`**, a small Go RFC 8555 client using
  `golang.org/x/crypto/acme`;
- **Arremon** serving HTTP-01 challenges from `acme_challenge_dir` on
  `127.0.0.1:5002` and serving issued certificates over TLS.

### Prerequisites

- Go toolchain; the ML-DSA CA build uses `GOTOOLCHAIN=go1.27.0` and is skipped
  when that toolchain is unavailable.
- OpenSSL 3.5 or newer for ML-DSA certificate serving. Set `OPENSSL_PREFIX` to
  a custom installation prefix if OpenSSL is not on the default search path.
- `127.0.0.1 acme.test` in `/etc/hosts` for the test CA domain validation
  (the probe can fall back to the IP identifier when it cannot modify hosts).
- Loopback ports 5002, 8443, 9443, 14000-14001 and 15000-15001 free.

### Running the simulation

```sh
bash test/acme_probe.sh
ACME_PROBE_SKIP_RELOAD_WAIT=1 bash test/acme_probe.sh   # skip the auto-reload wait
ACME_PROBE_KEEP=1 bash test/acme_probe.sh               # keep temporary state for inspection
```

Each check prints `ACME-PROBE: PASS`, `FAIL` or `SKIP`; the run ends with
`pass=N fail=0`. Coverage includes:

| Area | What is verified |
|---|---|
| Classical issuance | ECDSA P-256/384/521 and RSA-2048/4096 CSRs issued over HTTP-01 with chains verified against the Pebble root |
| Negative cases | An unsupported Ed25519 CSR is rejected and a blocklisted identifier is rejected |
| Renewal | Repeated issuance produces a new certificate serial |
| Certificate serving and reload | Arremon serves the issued certificate; replacing cert/key triggers metadata-based reload and the `acme_renew_hook` |
| Post-quantum issuance | ML-DSA-44/65/87 certificates are issued by the ML-DSA CA and carry ML-DSA public keys |
| Post-quantum serving | An OpenSSL Arremon build serves ML-DSA certificates via `tls_cert_pq`/`tls_key_pq`; classical clients still handshake, and mbedTLS rejects the configuration with a clear error |

The run writes logs and issued certificates to its temporary directory.

### Using the simulation client directly

```sh
cd test/acme-client
go build -o /tmp/acmeclient .
/tmp/acmeclient \
  -domain acme.test \
  -ca https://127.0.0.1:14000/dir \
  -challenge-dir /tmp/acme-challenge \
  -cert /tmp/cert.pem -key /tmp/key.pem \
  -key-type ec256 \
  -root https://127.0.0.1:15000/roots/0
```

`-key-type` accepts `ec256|ec384|ec521|rsa2048|rsa4096|ed25519|mldsa44|mldsa65|mldsa87`.
The challenge directory must be the `acme_challenge_dir` served by a running
Arremon, and the CA must be able to reach that server at the domain/port from
`httpPort` in the Pebble config (5002). The account key is always ECDSA
P-256; only the CSR key type varies, because `x/crypto/acme` JWS signing does
not support ML-DSA account keys. Two Pebble quirks are handled client-side:
Pebble omits the `Location` header on finalize-order responses, and the test
CA uses a self-signed management endpoint (`-root` fetches the root PEM).

The vendored test dependencies (`third-party/pebble`, `lego`, `acme.sh` and
`step-ca`) are described in [`third-party/README.md`](../third-party/README.md).
Build artifacts for local probes use ignored working directories and are not
required for production deployments. ML-DSA account keys are supported by
`lego` 5.10.x / `step-ca` and can be used for cross-checking CA behavior, but
are not required by Arremon itself.
