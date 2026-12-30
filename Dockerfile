# Minimal/core-only Arremon image: just the binary and default config.
# Build from a repository root where `make` produced ./arremon:
#   docker build -t arremon:minimal .
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY arremon /usr/local/bin/arremon
COPY arremon.conf /etc/arremon/arremon.conf
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/arremon", "/etc/arremon/arremon.conf"]
