# SoftHSM2 runtime copied from Janus CryptoBOM

This directory is a self-contained copy of the Linux SoftHSM runtime from
`/home/shahin/src/Janus_CryptoBOM/HSM` (see `README.janus.md` for the original
Janus documentation). The original Janus `HSM/` directory is ~4.9 GB because
it also contains the full SoftHSMv2/OpenSSL/vcpkg build tree and Windows
binaries; the Linux example copy keeps everything needed to run the same
PQC-enabled token setup:

- `runtime/lib/softhsm/libsofthsm2.so` — SoftHSM 2.7.0 built against
  OpenSSL 3.5 with ML-DSA (`CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA`).
- `runtime/bin/softhsm2-util`, `softhsm2-keyconv` — matching tools.
- `runtime/lib/libcrypto.so.3` — OpenSSL 3.5 runtime required by the copied
  SoftHSM module (loaded with `LD_LIBRARY_PATH` by `scripts/env.sh`).
- `linux-tokens/` — the original `JanusTestToken` token store. The example
  setup copies it into `runtime/tokens/` and adds seven example tokens, one
  per key identity/slot (`web-manual-ec`, `web-acme-ec`,
  `web-manual-mldsa`, `web-acme-mldsa`, `waf-active-ec`, `waf-passive-ec`,
  `waf-mldsa`).
- `config/` — the original Janus `softhsm2*.conf` files, kept for reference.
  The running config is generated at `runtime/softhsm2.conf` so the token
  directory is local to this example.

All tokens use user PIN `1234` (SO PIN `5678`) by default; configure
`HSM_PIN`, `HSM_SO_PIN`, token labels and CKA IDs in `../config.env`.
