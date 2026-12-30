# syntax=docker/dockerfile:1

# Arremon minimal/core-only image. Builds a stripped static binary with the
# vendored mbedTLS backend inside the builder stage, then copies only the
# binary, default config and sample static site into a small non-root runtime.
#
#   docker build -t arremon:x.y.z .
#   docker run --rm -p 8080:8080 --read-only --tmpfs /tmp arremon:x.y.z

FROM debian:bookworm-slim AS build

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY Makefile arremon.conf ./
COPY src ./src
COPY include ./include
COPY static ./static
COPY third-party/mbedTLS ./third-party/mbedTLS

ARG SOURCE_DATE_EPOCH=0
RUN make -j"$(nproc)" TARGET=arremon \
 && ./arremon --version \
 && ./arremon -t arremon.conf

FROM debian:bookworm-slim AS runtime
ARG VERSION=dev

LABEL org.opencontainers.image.title="Arremon" \
      org.opencontainers.image.description="Compact C11 web server and reverse proxy for modern protocols" \
      org.opencontainers.image.url="https://github.com/Sean-Khorasani/Arremon" \
      org.opencontainers.image.source="https://github.com/Sean-Khorasani/Arremon" \
      org.opencontainers.image.documentation="https://github.com/Sean-Khorasani/Arremon/blob/main/docs/DOCKER.md" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.variant="minimal"

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 arremon \
 && useradd --system --uid 10001 --gid arremon --home-dir /nonexistent --shell /usr/sbin/nologin arremon

COPY --from=build /src/arremon /usr/local/bin/arremon
COPY arremon.conf /etc/arremon/arremon.conf
COPY static/ /etc/arremon/static/

USER 10001:10001
EXPOSE 8080
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/ >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/arremon", "/etc/arremon/arremon.conf"]
