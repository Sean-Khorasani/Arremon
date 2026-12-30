# PKCS#11 / HSM TLS Keys

## Goal

Keep TLS private keys inside a PKCS#11 token instead of a file on disk. Arremon
uses its generic crypto-provider API for TLS handshake signatures, so the same
configuration works with PKCS#11 shared libraries from vendors such as
SafeNet/Gemalto Luna, Bull/Eviden, or Utimaco.

## Prerequisites

- An **OpenSSL build** of Arremon (mbedTLS rejects external key URIs):

  ```sh
  make TLS_BACKEND=openssl
  make modules
  ./arremon --tls-features
  ```

  For ML-DSA token keys, use OpenSSL ≥ 3.5 and a PQC-capable token.

- Vendor PKCS#11 shared object installed and reachable by the Arremon process.
  The path below is a placeholder; use the library your vendor ships.
- An initialized token/slot containing (or ready to generate) a key pair, user
  PIN available through a protected file.
- Matching X.509 certificate chain as a PEM file (the certificate is public;
  the private key stays in the token). The key algorithm must match the
  certificate (EC P-256/384/521, RSA, or ML-DSA where supported).
- `pkcs11-tool` or vendor tooling if you want to inspect token objects.

## 1. Configure the provider and generate a key

To create a key through Arremon’s admin commands, start with a temporary
config that loads the `pkcs11` module but has no TLS listener yet:

```nginx
# bootstrap.conf — temporary admin/key-generation server
workers 1
admin_listen /run/arremon/admin.sock
module_dir /usr/local/lib/arremon/modules

module pkcs11 {
    library /opt/vendor/pkcs11/libpkcs11.so
    token production-web
    pin_file /run/secrets/hsm-pin
}
```

```sh
sudo install -d /run/arremon
sudo install -m 600 -o root -g root /dev/null /run/secrets/hsm-pin
# write the token PIN into /run/secrets/hsm-pin, or use a secret mount
arremon -t bootstrap.conf
sudo ./arremon bootstrap.conf &

./arremon --admin /run/arremon/admin.sock crypto keygen pkcs11 \
  'pkcs11:token=production-web;id=01;label=web-ec-key' EC-P256

./arremon --admin /run/arremon/admin.sock crypto public-key pkcs11 \
  'pkcs11:token=production-web;id=01'

./arremon --admin /run/arremon/admin.sock quit
```

`crypto keygen` supports `EC-P256/EC-P384/EC-P521`, `RSA-2048/3072/4096` and
`ML-DSA-44/65/87`. Key URIs accept `token=`, `slot=`, `slot_id=` or
`label=`/`object=` plus `id=` as documented in
[`docs/MODULES.md`](../MODULES.md). If your organization requires keys never
to be generated outside the HSM’s own tooling, create the key pair and CSR
with vendor tooling instead, then import the certificate.

Obtain a certificate for that key (vendor CSR tooling, or the CSR → CA → import
flow in [`examples/pkcs11-hsm/`](../../examples/pkcs11-hsm/README.md)) and save
the PEM chain at `/etc/arremon/cert.pem`.

## 2. Production TLS config

```nginx
workers 2
max_connections 1024
admin_listen /run/arremon/admin.sock
module_dir /usr/local/lib/arremon/modules
tls_handshake_offload auto
offload_threads 2

module pkcs11 {
    library /opt/vendor/pkcs11/libpkcs11.so
    token production-web
    pin_file /run/secrets/hsm-pin
}

server {
    tls_listen 0.0.0.0:443
    server_name example.com
    root /var/www/example
    index index.html

    tls_cert /etc/arremon/cert.pem
    tls_key  pkcs11:token=production-web;id=01;label=web-ec-key
    tls_min_version 1.2
}
```

Validate and start:

```sh
arremon -t /etc/arremon/arremon.conf
sudo ./arremon /etc/arremon/arremon.conf
```

With `tls_handshake_offload auto` (default), handshakes for external-key sites
run on the per-worker offload pool over memory BIOs so slow token signatures do
not block the event loop; `header_timeout` bounds the handshake. Set
`tls_handshake_offload 0` for synchronous inline testing. `tls_ktls 1` is
available where the OpenSSL build/kernel supports it, but is not used for
offloaded memory-BIO handshakes. External-key QUIC handshakes remain
synchronous.

## Verification

```sh
curl -i --resolve example.com:443:127.0.0.1 https://example.com/
openssl s_client -connect 127.0.0.1:443 -servername example.com </dev/null \
  | openssl x509 -noout -subject -issuer -dates

# Public key from the token matches the certificate
openssl x509 -in /etc/arremon/cert.pem -pubkey -noout
./arremon --admin /run/arremon/admin.sock crypto public-key pkcs11 \
  'pkcs11:token=production-web;id=01'
```

Confirm no private key file exists in the web config directory and that
`tls_key` is a `pkcs11:` URI in `arremon --dump-config` / the site config
(`arremon --admin /run/arremon/admin.sock status example.com`).

## Troubleshooting and notes

- **Config fails with “requires OpenSSL” or similar**: rebuild with
  `TLS_BACKEND=openssl`; verify `./arremon --tls-features` reports the OpenSSL
  backend.
- **Token/session errors**: check the shared-library path, token label or slot
  index, PIN file permissions, and that the vendor library was initialized and
  the worker can load it (including after `user`/`group`/`chroot` drops).
- **Certificate/key mismatch**: compare the certificate public key with
  `crypto public-key`; the CKA_ID/label in `tls_key` must select the same key
  pair that signed the CSR.
- **Slow handshakes**: keep `tls_handshake_offload auto` and size
  `offload_threads`; provider callbacks may run on worker threads and must
  synchronize shared state (the built-in `pkcs11` module does).
- **PIN handling**: use `pin_file` with restrictive permissions in production
  rather than inline `pin`. Protect config files as secrets.
- **Local lab**: for testing, SoftHSM is a PKCS#11 crypto simulator, not
  hardware; Arremon’s bundled example uses it to exercise the same provider
  path. Use real HSM libraries for production keys.

## Related

- [PKCS#11 module reference](../MODULES.md)
- [TLS/ACME tutorial](tls-acme.md) (ACME with HSM-held keys)
- [Configuration reference](../CONFIG.md) (`tls_key`, offload, kTLS)
- [PKCS#11/HSM example](../../examples/pkcs11-hsm/README.md)
- [Third-party WAF + HSM TLS example](../../examples/third-party-waf/README.md)
