# ACME certificates and local PKI simulation

Minnow provides the server-side pieces needed to obtain and rotate
certificates with any RFC 8555 client (certbot, lego, acme.sh, step-ca, ...),
and (in OpenSSL builds) ships a built-in ACME HTTP-01 client:

1. **HTTP-01 challenge serving** at `/.well-known/acme-challenge/<token>`,
2. **zero-downtime certificate reload** when the certificate file changes,
3. an optional **renewal hook** command.

## Built-in ACME client (`--acme-issue`)

OpenSSL builds include a self-contained RFC 8555 client:

```sh
./minnow --acme-issue <directory-url> <domain> <challenge-webroot> \
         <cert-out> <key-out> [account-key.pem]
```

It registers an ECDSA P-256 account (key persisted in `account-key.pem`,
default `<cert-out>.account.pem`), creates an order, writes the http-01 key
authorization into `<challenge-webroot>/<token>` (point `acme_challenge_dir`
at that directory with Minnow running on the CA's validation port), responds
to the challenge, polls the authorization, finalizes with a freshly generated
P-256 CSR and writes the PEM certificate chain and private key. Set
`MF_ACME_INSECURE=1` to skip verification of the ACME server certificate (for
local test CAs) or `MF_ACME_CA=<bundle.pem>` to trust a private CA. The same
CA config is exercised by `test/acme_c_probe.py` against Pebble.

## Module-driven issuance and renewal (`module acme`)

OpenSSL builds also load the `acme` module, which runs one or more background
HTTP-01 jobs and writes certificate chains and keys (remote/HSM keys are
supported):

```nginx
module acme {
    directory https://acme-v02.api.letsencrypt.org/directory
    domain example.com
    webroot /var/www/acme
    cert /etc/minnow/cert.pem
    key /etc/minnow/key.pem            # omit when key_provider is set
    key_provider pkcs11                # optional HSM/provider-held key
    key_uri pkcs11:token=web-acme-ec;id=02
    key_alg EC-P256                    # EC-P256/EC-P384 or ML-DSA-44/65/87
    account_key /etc/minnow/account.pem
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
  (Pebble reuses authorizations per identifier), the client skips re-solving
  the challenge and proceeds to finalize. Use distinct domains for concurrent
  jobs on a local Pebble CA to avoid authorization-state races.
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
./minnow acme list          # site, token, used flag for registered challenges
./minnow acme clear         # forget all registered challenges
./minnow cache flush [site] # flush the static cache
```

When `admin_token` is configured, prefix commands with `token <secret> `,
for example `./minnow --admin /run/minnow-admin.sock token s3cret acme list`.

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
acme_renew_hook "systemctl reload minnow"
```

You can also reload explicitly after replacing files (`./minnow reload`), and
new certificates take effect for new connections without interrupting
existing ones. `SIGHUP` only reopens the log file; it does not reload
configuration.

## Production workflow

A minimal webroot setup with certbot:

```nginx
# /etc/minnow/minnow.conf
acme_renew_hook "systemctl reload minnow" # optional notification hook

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
     /etc/minnow/minnow.conf /run/minnow-admin.sock
```

It runs `certbot certonly --webroot -w <webroot> -d <domain>`, points the
config’s `tls_cert`/`tls_key` lines at `/etc/letsencrypt/live/<domain>/...`
and sends `reload` to the admin socket. Adjust the script (or use certbot’s
own `--deploy-hook "./minnow reload"`) for non-standard certificate paths.

## Local ACME and PKI simulation

`test/acme_probe.sh` exercises the whole path end-to-end against local CAs
without contacting any public ACME server. It uses:

- **Pebble** (`third-party/pebble`, a local test ACME CA) in two modes:
  classical ECDSA CA on `127.0.0.1:14000` (management `:15000`) and an
  ML-DSA CA on `127.0.0.1:14001` (management `:15001`) built with Go 1.27;
- **`test/acme-client`**, a small Go RFC 8555 client using
  `golang.org/x/crypto/acme`;
- **Minnow** serving the HTTP-01 challenge from `acme_challenge_dir` on
  `127.0.0.1:5002`, then serving issued certificates over TLS.

### Prerequisites

- Go toolchain (the classical client/Pebble build uses the installed Go; the
  ML-DSA CA build uses `GOTOOLCHAIN=go1.27.0` and is skipped if unavailable).
- OpenSSL ≥ 3.5 for the post-quantum serving phase, looked up at
  `$OPENSSL_PREFIX` or `$HOME/.local/openssl-4.1.1` (the probe builds an
  OpenSSL-backend Minnow at `<repo>/local/minnow-openssl`; `local/` is the
  git-ignored local build/tool cache, overridable with `MF_LOCAL_DIR`).
- `127.0.0.1 acme.test` in `/etc/hosts` (the probe adds it when it can; if
  not, it falls back to the IP identifier `127.0.0.1` and skips that note).
- Local ports 5002, 8443, 9443, 14000–14001 and 15000–15001 free.

### Running

```sh
bash test/acme_probe.sh
ACME_PROBE_SKIP_RELOAD_WAIT=1 bash test/acme_probe.sh   # skip the 64 s auto-reload wait
ACME_PROBE_KEEP=1 bash test/acme_probe.sh               # leave servers/temp dir for inspection
```

Each check prints `ACME-PROBE: PASS ...` (or `FAIL`/`SKIP`), ending with
`pass=N fail=0`. A full run covers:

| Phase | What is verified |
|---|---|
| 1. Classical issuance | `ec256`, `ec384`, `ec521`, `rsa2048` and `rsa4096` CSRs are issued over HTTP-01 and chains verify against the Pebble root |
| 2. Negative cases | An `ed25519` CSR is rejected by the CA (`badCSR`); a blocklisted domain (`blocked-domain.example`) is rejected (`rejectedIdentifier`) |
| 3. Renewal | Two ECDSA issuances produce different serials |
| 4. Serving | Minnow serves the issued certificate; replacing cert+key triggers the mtime-based reload and `acme_renew_hook` (64 s wait by default) |
| 5. PQ issuance | `mldsa44`, `mldsa65`, `mldsa87` certificates are issued by the ML-DSA CA and carry ML-DSA public keys |
| 6. PQ serving | Minnow (OpenSSL backend) serves the ML-DSA certificate to PQ clients via `tls_cert_pq`/`tls_key_pq`, classical clients still handshake, and the mbedTLS build rejects the PQ config with a clear error |

The result depends on what is installed: everything present gives 21
passing checks; on a machine without the Go 1.27 toolchain the PQ phases are
reported as skips and the rest still pass. Written to the probe’s temp
directory are `pebble*.log`, `minnow*.log`, `serve.conf`, `pq-serve.conf`,
`issue-*.log` and the issued `cert-*.pem`/`.key` files (kept with
`ACME_PROBE_KEEP=1`).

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
Minnow, and the CA must be able to reach that server at the domain/port from
`httpPort` in the Pebble config (5002). The account key is always ECDSA
P-256; only the CSR key type varies, because `x/crypto/acme` JWS signing does
not support ML-DSA account keys. Two Pebble quirks are handled client-side:
Pebble omits the `Location` header on finalize-order responses, and the test
CA uses a self-signed management endpoint (`-root` fetches the root PEM).

The vendored source snapshots (`third-party/pebble`, `lego`, `acme.sh`,
`step-ca`) live in this repository; see `third-party/README.md` for pinned
versions and build notes. Probe build outputs go to the git-ignored
`<repo>/local/` directory. ML-DSA account
keys are supported by `lego` 5.10.x / `step-ca` and are useful for
cross-checking CA behavior, but are not needed by Minnow itself.
