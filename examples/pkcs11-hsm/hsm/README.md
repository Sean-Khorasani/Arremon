# Bundled SoftHSM Runtime

This directory contains the self-contained Linux SoftHSM 2.7.0 runtime used by
the PKCS#11 and third-party WAF examples. It provides ML-DSA/post-quantum
token support without requiring a system SoftHSM package.

## Contents

- `runtime/lib/softhsm/libsofthsm2.so` — SoftHSM 2.7.0 module built against
  OpenSSL 3.5, with `CKM_ML_DSA_KEY_PAIR_GEN` and `CKM_ML_DSA` support.
- `runtime/bin/softhsm2-util`, `softhsm2-keyconv` — matching SoftHSM tools.
- `runtime/lib/libcrypto.so.3` — OpenSSL 3.5 runtime required by the bundled
  SoftHSM module. `scripts/env.sh` adds this directory to `LD_LIBRARY_PATH`
  and uses a separate library path for OpenSSL 4 CLI tools.
- `linux-tokens/` — base SoftHSM token store used when initializing
  `runtime/tokens/`. The example setup creates seven example tokens, one per
  key identity/slot, plus the base token.

All tokens use user PIN `1234` and SO PIN `5678` by default. Configure
`HSM_PIN`, `HSM_SO_PIN`, token labels and CKA IDs in `../config.env`.

The running SoftHSM configuration is generated at `runtime/softhsm2.conf`
with paths local to the extracted example or release bundle, so the directory
is relocatable.

SoftHSM and OpenSSL are distributed under their respective upstream licenses.
See the upstream SoftHSM and OpenSSL projects for source and license details.
