# Docker and Compose Quickstart

## Goal

Build and run Arremon container images, use the root Compose files as starting
points, and verify the containers locally.

## Prerequisites

- Docker Engine with Compose v2 (`docker compose version`).
- Repository checked out locally; no host C toolchain is needed because the
  Dockerfiles build in a builder stage.
- Network access during image builds to install packages from Debian mirrors.

## Images

The repository provides multi-stage Dockerfiles in the root:

- [`Dockerfile`](../../Dockerfile) — minimal core-only image. Builds Arremon
  with vendored mbedTLS in `debian:bookworm-slim`, copies the binary, default
  `arremon.conf` and `static/` site into `/etc/arremon/`, runs as non-root UID/
  GID `10001:10001`, exposes `8080`, adds a `curl` healthcheck and sets
  `ENTRYPOINT ["/usr/local/bin/arremon", "/etc/arremon/arremon.conf"]`.
- [`Dockerfile.full`](../../Dockerfile.full) — full image. Also builds
  first-party modules, runs `arremon -t`, installs runtime libraries (`libssl3`,
  `libpcre2-8-0`, `libbrotli1`, `libzstd1`), copies modules to
  `/usr/local/lib/arremon/modules/` and public headers to
  `/usr/local/include/arremon/`, and sets
  `MF_MODULE_DIR=/usr/local/lib/arremon/modules`.
- [`Dockerfile.openssl`](../../Dockerfile.openssl) — OpenSSL production image
  on Debian trixie (OpenSSL 3.5+): core linked to system OpenSSL, all
  first-party modules (including `pkcs11`) and headers, for QUIC/HTTP/3,
  OCSP stapling, ML-DSA, kTLS and HSM-backed TLS keys. The build asserts
  `--tls-features` reports `backend=OpenSSL`, `quic_tls=1` and `mldsa=1`.
- [`Dockerfile.llm-guard`](../../Dockerfile.llm-guard) — LLM/MCP guardrail lab
  image used by the guardrail Compose file; it packages the enforce/observe/
  direct listeners, `llm_guard` module and mock backend.

The images use a read-only-friendly runtime layout and expect writable `/tmp`
(tmpfs) when you enable the default admin socket or other temporary files.
Replace `x.y.z` in the image tags below with the release version you want to
build or run (or use `latest`).

## 1. Build and smoke-test

```sh
docker build -t arremon:x.y.z -f Dockerfile .
docker build -t arremon:x.y.z-full -f Dockerfile.full .
docker build -t arremon:x.y.z-llm-guard -f Dockerfile.llm-guard .
docker build -t arremon:x.y.z-openssl -f Dockerfile.openssl .

# Optional repository smoke test for all four images (minimal|full|llm-guard|openssl)
sh scripts/docker_smoke.sh all
```

Run the minimal image with the same read-only posture as the Compose files:

```sh
docker run --rm -p 8080:8080 --read-only --tmpfs /tmp \
  --security-opt no-new-privileges:true --cap-drop ALL \
  arremon:x.y.z
# in another terminal
curl -i http://127.0.0.1:8080/
```

The default config serves `root static` relative to `/etc/arremon/`, which is
why the minimal image copies the sample site to `/etc/arremon/static/`.

## 2. Run with a mounted site and config

Create a config listening on `0.0.0.0:8080` (remember the runtime runs as
UID 10001, so mounted files must be world-readable):

```nginx
# arremon.docker.conf
workers 1
admin_listen none
server {
    listen 0.0.0.0:8080
    root /var/www/site
    index index.html
    health_path /healthz
}
```

```sh
docker run --rm -p 8080:8080 --read-only --tmpfs /tmp \
  -v "$PWD/examples/static-gallery/public:/var/www/site:ro" \
  -v "$PWD/arremon.docker.conf:/etc/arremon/arremon.conf:ro" \
  arremon:x.y.z

# Validate the mounted config before starting
docker run --rm \
  -v "$PWD/arremon.docker.conf:/etc/arremon/arremon.conf:ro" \
  arremon:x.y.z -t /etc/arremon/arremon.conf
```

Use `arremon:x.y.z-full` when the config contains `module <name> { ... }`
blocks; `/usr/local/lib/arremon/modules` is already on the module search path
via `MF_MODULE_DIR`.

## 3. Compose files (starting points)

Four Compose files live in the repository root:

- [`docker-compose.yml`](../../docker-compose.yml) — builds `Dockerfile` as
  service `arremon`, publishes `127.0.0.1:8080:8080`, runs with `read_only`,
  tmpfs `/tmp` and dropped capabilities.
- [`docker-compose.full.yml`](../../docker-compose.full.yml) — builds
  `Dockerfile.full` as service `arremon-full`, publishes `127.0.0.1:8081:8080`
  with the same hardening defaults.
- [`docker-compose.openssl.yml`](../../docker-compose.openssl.yml) — builds
  `Dockerfile.openssl` as service `arremon-openssl`, publishes
  `127.0.0.1:8082:8080` with the same hardening defaults for the production
  OpenSSL profile.
- [`docker-compose.llm-guard.yml`](../../docker-compose.llm-guard.yml) — builds
  `Dockerfile.llm-guard` as service `arremon-llm-guard`, publishes
  `127.0.0.1:8100`–`8102` for enforce/observe/direct, and keeps the mock
  backend (`:9220`) inside the container network.

Treat these as starting points: adjust ports, mounts, resource limits, TLS
termination and configuration for your environment.

```sh
docker compose up --build -d
curl -i http://127.0.0.1:8080/
docker compose ps
docker compose logs -f

docker compose -f docker-compose.full.yml up --build -d
curl -i http://127.0.0.1:8081/
docker compose -f docker-compose.full.yml down

docker compose -f docker-compose.openssl.yml up --build -d
curl -i http://127.0.0.1:8082/
docker compose -f docker-compose.openssl.yml down

docker compose -f docker-compose.llm-guard.yml up --build -d
curl -i http://127.0.0.1:8100/__arremon_health
docker compose -f docker-compose.llm-guard.yml down
```

The Compose files pass `--read-only` and a writable `/tmp` tmpfs. If you add
`admin_listen` under `/run` or write logs inside the container, add a matching
tmpfs or volume.

## Verification

```sh
curl -i http://127.0.0.1:8080/
curl -i http://127.0.0.1:8080/healthz
docker inspect --format '{{.State.Health.Status}}' <container>
docker exec <container> /usr/local/bin/arremon --version
docker run --rm --entrypoint /usr/local/bin/arremon arremon:x.y.z-openssl --tls-features
```

For the LLM guard image, check the enforce/observe/direct dashboards on
`8100`–`8102` (the example’s mock backend is on `9220` inside the container).
For the OpenSSL image, `sh scripts/docker_smoke.sh openssl` also verifies a
TLS 1.3 handshake with a mounted certificate/key and the shipped `pkcs11`
module; see [`docs/DOCKER.md`](../DOCKER.md#openssl-production-image-and-hsm-runbook)
for the HSM/PKCS#11, OCSP, CRL and kTLS container runbook.

## Troubleshooting and notes

- **Build failures**: check Docker network access to Debian package mirrors;
  the builder installs `build-essential` and, for the full image, OpenSSL/PCRE2
  headers.
- **Module load failures**: use `arremon:x.y.z-full` and verify
  `module_dir`/`MF_MODULE_DIR` resolves to `/usr/local/lib/arremon/modules`;
  manifests must sit beside the `.so` files.
- **Permission denied on mounted files**: the runtime UID is 10001; make
  config/site files readable by that user (or adjust ownership).
- **Config not found**: the entrypoint always passes
  `/etc/arremon/arremon.conf`; mount your config at that exact path.
- **Read-only filesystem errors**: add a tmpfs/volume for any writable path
  you introduce (for example an admin socket directory, TLS ACME webroot or
  module cache). Use `admin_listen none` if runtime control is not needed.

## Related

- [Configuration reference](../CONFIG.md)
- [Modules reference](../MODULES.md)
- [Static site on a VPS](static-site-vps.md)
- [LLM/MCP guardrail tutorial](llm-mcp-guardrail.md)
- [`examples/llm-guard/`](../../examples/llm-guard/README.md)
- [`scripts/docker_smoke.sh`](../../scripts/docker_smoke.sh)
