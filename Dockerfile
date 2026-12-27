FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY minnow /usr/local/bin/minnow
COPY minnow.conf /etc/minnow/minnow.conf
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/minnow", "/etc/minnow/minnow.conf"]
