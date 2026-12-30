---
title: "Zero-downtime reloads: staging, committing and retiring generations"
date: 2026-12-24
summary: Arremon applies configuration, certificate, and module updates through an all-worker staged transaction while in-flight requests keep the generation that started them.
tags: [reloads, architecture, operations, modules]
---

A web server that requires a restart to change a route or certificate is a server that gets restarted during the day. Arremon treats configuration and module updates as generations: workers prepare a complete new state, commit it together or abort together, and retire the old state only when the work pinned to it finishes.

## The transaction

Reloads are coordinated by the master, which never loads or executes module code. The sequence is:

1. **Stage.** Every worker prepares the new configuration and module generation without touching live state: resolve and verify module manifests and signatures, copy libraries to content-addressed paths, `dlopen` with `RTLD_NOW|RTLD_LOCAL`, run `init`/`configure` and per-site `compile`, and build fresh TLS contexts. Each worker acknowledges success or reports an error through shared memory.
2. **Commit.** The master publishes a commit only if every worker staged successfully; otherwise it publishes abort and workers discard staged resources. The admin `reload` command returns after the transaction decision, so a compile error leaves the previous configuration active everywhere.
3. **Drain and retire.** Requests and connections pin the generation that created them. A retired generation keeps serving its in-flight work, then module `shutdown` callbacks run and resources are released. New connections and new requests use the new generation.

Because the old generation stays alive for pinned requests, an in-flight response is not truncated when a worker swaps routing tables or module instances. It also means a module that spawns threads must stop and join them in `shutdown`; retirement is not a substitute for clean lifecycle code.

## What can change live

Configuration reload is broad but not unlimited. Per-site settings such as routes, roots, server names, `strict_host`, HTTP/2 settings, early hints, redirects, logging, and TLS certificate/key/CRL/client-CA paths and verification policy can change live. With modules, module blocks can be added, removed, or changed and the new module generation is staged with the same transaction.

Process-wide settings that cannot be changed safely in place stay fixed across reload: listener layout, worker count, cache and timing limits, global connection limits, and TLS policy such as minimum version, tickets, ALPN, and certificate compression. Changing those requires a restart. The example in [`examples/zero_downtime_reload/`](../../examples/zero_downtime_reload/README.md) deliberately keeps all of them identical between its two configs so the reload succeeds:

```nginx
workers 2
max_connections 512
admin_listen /tmp/arremon-reload-admin.sock
header_timeout 15
backend_timeout 30
max_header 16k
max_body 1m
cache_size 8m
cache_file_max 128k
cache_entries 512
cache_revalidate 1

listen 127.0.0.1:8092
root site-a          # becomes site-b on reload
index index.html
log_level info
log_format common    # becomes json on reload
```

Run it with:

```sh
./arremon --admin /tmp/arremon-reload-admin.sock reload \
  "$PWD/examples/zero_downtime_reload/arremon-reloaded.conf"
sh examples/zero_downtime_reload/reload-demo.sh
```

The script streams traffic while swapping `site-a` for `site-b` and switching request logs from common to JSON, checking that every response stays 200. For a running server, `arremon reload [path]` or the admin `reload` verb does the same work; a failed validation preserves the previous config on all workers.

## Certificates and ACME

TLS material has a dedicated refresh path. Point `tls_cert`, `tls_key`, `tls_crl`, and `tls_client_ca` at files that are replaced atomically (for example symlinks into a versioned directory). Workers build new TLS contexts while existing connections finish with their previous context. The master also watches certificate metadata for the site configured to trigger certificate-change handling and initiates a zero-downtime reload, running `acme_renew_hook` if configured. The hook is how the HSM lab re-imports renewed ACME certificates into its token as X.509 objects. Explicit reload remains available after deploying certificates externally.

The admin socket also offers `pause`/`resume` and `drain`/`undrain` for maintenance. Pausing makes new requests return 503 while established connections, cached responses, and WebSocket tunnels continue; health checks report 503 while paused or draining.

## Module hot-plugging

The same transaction covers module lifecycle. Add or remove a `module <name> { ... }` block and run `reload` to activate or unload it. Admin verbs expose inventory and validation: `module list [--json]`, `module info <name|id>`, `module validate <path>`, `module load <path>`, `module unload <name>`, and `module reload [config-path]` or `module reload <name> <path>`. Admin-loaded modules are staged across workers, appear as `configured=false`, can survive config reloads and worker restarts, and may later be referenced by name from a module block. Unload refuses modules still referenced by configuration.

Verification is intentional: libraries are copied to content-addressed paths so overwriting an original file cannot change a mapped module, and manifest/hash/signature validation is repeated in every worker. This is why a bad update rolls back cleanly instead of producing mixed worker states.

## Evidence and limits

The repository's module benchmark gate compares a header-only filter with the core build and exercises live reload under load. In the documented snapshot it ran 1,000 configuration/module reload cycles under continuous traffic with 1,441,975 requests and 0 failed responses. That is one measured test configuration, not a universal guarantee; reload cost grows with module count, TLS contexts, and per-site compilation work.

Limits worth repeating: process-wide settings require restart; modules must release resources in `shutdown`; external-key TLS providers may run off-thread and must synchronize state; external-key QUIC handshakes stay synchronous; runtime overrides of `log_level`/`log_format` persist until restart, including across reloads. See [`docs/OPERATIONS.md`](../OPERATIONS.md), [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md), and [`docs/MODULES.md`](../MODULES.md) for the complete rules.
