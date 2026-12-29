# Minimal/core-only Minnow image: just the binary and default config.
# Build from a repository root where `make` produced ./minnow:
#   docker build -t minnow:minimal .
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY minnow /usr/local/bin/minnow
COPY minnow.conf /etc/minnow/minnow.conf
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/minnow", "/etc/minnow/minnow.conf"]
