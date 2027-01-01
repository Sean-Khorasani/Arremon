# Docker and Compose

Arremon ships three multi-stage Dockerfiles at the repository root and three
matching Compose files. Images are built from source inside a Debian
`bookworm-slim` builder stage, then copied into a minimal non-root runtime
stage. No host C toolchain is required.

| Image | Dockerfile | Contents | Ports |
|---|---|---|---|
| Minimal core | [`Dockerfile`](../Dockerfile) | Core binary with vendored static mbedTLS, default config, sample `static/` site | `8080` |
| Full modules | [`Dockerfile.full`](../Dockerfile.full) | Core + all first-party native modules, manifests, public headers (`include/arremon/`), `MF_MODULE_DIR` pre-set | `8080` |
| LLM/MCP guardrail lab | [`Dockerfile.llm-guard`](../Dockerfile.llm-guard) | Core + `llm_guard` module + deterministic mock OpenAI/MCP backend + dashboard | `8100` enforce, `8101` observe, `8102` direct |

All three Dockerfiles build the minimal static mbedTLS core for evaluation and
module labs. For production TLS capabilities (HTTP/3/QUIC, ECH, OCSP stapling,
ML-KEM/ML-DSA groups, PKCS#11/HSM external keys, kTLS), use the OpenSSL profile
described in [`TLS_PROFILES.md`](TLS_PROFILES.md) and the release `system-openssl`
or pinned-prefix variant, not the default minimal image.

## Quick start

```sh
# Minimal image
docker build -t arremon:x.y.z .
docker run --rm -p 8080:8080 --read-only --tmpfs /tmp arremon:x.y.z
curl -sS http://127.0.0.1:8080/ | head

# Full modules image
docker build -f Dockerfile.full -t arremon:x.y.z-full .
docker run --rm -p 8080:8080 --read-only --tmpfs /tmp \
  --tmpfs /var/lib/arremon/modules:rw,exec,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=0700 \
  arremon:x.y.z-full

# LLM/MCP guardrail lab
docker build -f Dockerfile.llm-guard -t arremon:x.y.z-llm-guard .
docker run --rm -p 8100:8100 -p 8101:8101 -p 8102:8102 \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=32m \
  --tmpfs /var/lib/arremon/llm-guard:rw,noexec,nosuid,size=64m,uid=10001,gid=10001,mode=0755 \
  --tmpfs /var/lib/arremon/modules:rw,exec,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=0700 \
  arremon:x.y.z-llm-guard
# dashboard: http://localhost:8100/ (enforce), :8101/ (observe), :8102/ (direct)
```

Replace `x.y.z` in the image tags above with the release version you want to
build or pull.

## Compose recipes

All Compose files in the repository root use `read_only: true`,
`security_opt: [no-new-privileges:true]`, `cap_drop: [ALL]`, tmpfs mounts for
writable paths and localhost-only published ports.

```sh
# Minimal core demo -> http://localhost:8080/
docker compose up --build

# Full modules demo -> http://localhost:8081/
docker compose -f docker-compose.full.yml up --build

# LLM/MCP guardrail lab -> enforce :8100, observe :8101, direct :8102
docker compose -f docker-compose.llm-guard.yml up --build
```

The llm-guard Compose file keeps the mock backend port (`9220`) internal to
the container network. The lab is a synthetic local demonstration; do not
expose it to untrusted networks.

## Runtime details

- **Non-root:** all images create user/group `arremon` with UID/GID
  `10001:10001` and run as that user. No runtime package installation or
  entrypoint scripting is needed except the llm-guard lab's supervisor.
- **Read-only friendly:** the minimal and full images need only a writable
  `/tmp` (the admin socket defaults to `/tmp/mfws-admin-10001.sock`). Mount a
  persistent volume if you enable logs, cache files or ACME state. The
  full and llm-guard images set `ARREMON_MODULE_TMPDIR=/var/lib/arremon/modules`,
  a directory where the module loader copies verified `.so` files before
  `dlopen`; when using `--read-only`, mount a non-`noexec` tmpfs there
  (`uid=10001,gid=10001,mode=0700`). The llm-guard image also needs a writable
  `/var/lib/arremon/llm-guard` (tmpfs in Compose).
- **Healthcheck:** minimal/full images use
  `curl -fsS http://127.0.0.1:8080/` every 30s; llm-guard uses
  `/__arremon_health` on port 8100.
- **Signals:** `STOPSIGNAL SIGTERM`; the server performs graceful shutdown.
- **Labels:** images carry OCI labels (title, description, source, version,
  license, variant). The runtime stage accepts `--build-arg VERSION=x.y.z`
  (the CI workflow passes the version from `src/common.h` automatically;
  manual builds default to `dev`). CI builds attach BuildKit provenance and
  SBOM attestations in the publish workflow.
- **Config:** the default `arremon.conf` and sample site are installed under
  `/etc/arremon/`. Provide a custom config by mounting it at
  `/etc/arremon/arremon.conf` and overriding the entrypoint arguments:

  ```sh
  docker run --rm -p 443:443 -p 80:80 \
    --entrypoint /usr/local/bin/arremon \
    -v "$PWD/arremon.conf:/etc/arremon/custom.conf:ro" \
    -v "$PWD/certs:/etc/arremon/certs:ro" \
    -v "$PWD/site:/srv/site:ro" \
    --tmpfs /tmp --tmpfs /var/lib/arremon/modules:rw,exec,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=0700 \
    --read-only \
    arremon:x.y.z /etc/arremon/custom.conf
  ```

  Mounted configurations must use paths that exist inside the container and
  should set `admin_listen /tmp/admin.sock` (or `none`) if `/run` is not
  writable.

### Full image module notes

`Dockerfile.full` compiles and installs all first-party modules and manifests
under `/usr/local/lib/arremon/modules/` and sets
`MF_MODULE_DIR=/usr/local/lib/arremon/modules`. Runtime packages included:
`libssl3`, `libpcre2-8-0`, `libbrotli1`, `libzstd1`. Optional third-party
bridges that require extra shared libraries (`libmodsecurity`, `libcoraza`,
WASM runtimes) are not bundled; extend the image with those libraries and
mount/build the matching module when needed. SoftHSM and PKCS#11 examples in
this repository use a PKCS#11 crypto simulator for local testing, not
hardware; production HSM deployments map a vendor PKCS#11 shared library and
PKCS#11 provider module into the container.

### llm-guard image notes

The llm-guard image sets `APP_BIND=0.0.0.0` so the dashboard is reachable
through Docker's published ports even though the example defaults to
loopback outside containers. Runtime includes `python3` for the mock backend
and `curl` for healthchecks. The image copies the example from
`examples/llm-guard/` (minus runtime data) and starts the three listeners plus
the backend through `docker/llm-guard-entrypoint.sh`.

## Publishing to GHCR

[`.github/workflows/docker.yml`](../.github/workflows/docker.yml) builds and
pushes three image variants to

```text
ghcr.io/sean-khorasani/arremon
```

Tag conventions produced by the workflow:

| Ref | Tags |
|---|---|
| `vX.Y.Z` tag | `X.Y.Z`, `X.Y`, `latest` (minimal); `X.Y.Z-full`, `X.Y-full`, `latest-full`; `X.Y.Z-llm-guard`, `X.Y-llm-guard`, `latest-llm-guard` |
| `main` branch | `main`, `latest` (+ `-full`, `-llm-guard`), `sha-<commit>` variants |
| Pull request | build only (amd64), no push; includes image smoke tests |

On pushes/tags the workflow builds multi-architecture images
(`linux/amd64,linux/arm64`) with Buildx/QEMU, caches layers in GitHub Actions
cache, and enables provenance and SBOM generation. Pulling requires a GitHub
token authenticated with `docker login ghcr.io` if the package remains
private; public packages can be pulled directly once published. Docker Hub is
not published by this repository; use GHCR, the release archives, or build
locally from the Dockerfiles.

Publishing depends on the workflow having run successfully on GitHub Actions
with `packages: write` permission (already declared in the workflow). Confirm
package visibility in the repository's Packages settings after the first
push.

## Build, smoke tests and multi-arch notes

Run the local smoke script (requires a working Docker daemon):

```sh
sh scripts/docker_smoke.sh all          # or: minimal | full | llm-guard
```

The script builds each image, runs `arremon --version`, starts the container
with `--read-only`, dropped capabilities and tmpfs mounts, waits for the
healthcheck and verifies HTTP responses. For the full image it checks that WAF
and `llm_guard` module files and public headers are present. For the
llm-guard image it exercises the 18-case dashboard/health endpoint and a real
blocked prompt-injection request (`403`, rule `LLM01-001`) plus the observe
listener (`200`). Compose files are syntax-validated with
`docker compose config --quiet`.

Local release testing validated `linux/amd64`.
`linux/arm64` images are built in CI with QEMU when the workflow runs; if you
need to cross-build locally:

```sh
docker buildx create --use --name arremon-builder
docker buildx build --platform linux/amd64,linux/arm64 -f Dockerfile -t arremon:x.y.z .
```

## Security notes

- Never bake private keys, certificates, tokens or customer config into
  images; mount them read-only at runtime.
- Keep the admin Unix socket private (`/tmp` tmpfs, not shared across
  untrusted containers); it is mode `0600` by design.
- Running `--read-only` with `--cap-drop ALL` and
  `--security-opt no-new-privileges` is the recommended baseline. Binding to
  privileged ports inside a container requires `CAP_NET_BIND_SERVICE` or a
  reverse proxy on an unprivileged port.
- The `examples/llm-guard` lab and other examples under `examples/` are
  synthetic/teaching deployments; do not treat them as hardened production
  services.
- Images are based on Debian `bookworm-slim`; rebuild regularly to pick up
  base-image security updates. Dependabot is configured for the Docker
  ecosystem.
