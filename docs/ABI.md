# Minnow Module ABI v1

The public module ABI lives in `include/minnow/abi.h` and
`include/minnow/module.h`. Modules include only `include/minnow/*` and link
against no Minnow object files or internal headers.

## Versioning

* `MF_ABI_MAJOR 1`, `MF_ABI_MINOR 14` (v1.1 appended async completion APIs; v1.2 appended authn/authz/upstream phase callbacks and shared KV host APIs; v1.3 adds the STREAM phase for streaming HTTP bodies/WebSocket frames; v1.4 added the TLS_HELLO phase; v1.5 adds the non-buffered REQUEST_BODY phase and H2 extended-CONNECT WebSocket frame filtering; v1.6 adds `http_request_ex` with h2c/TLS-ALPN-h2 HTTP/2, pooling, streaming callbacks and cancellation; v1.7 adds the shared SHM arena, shared module metrics, trace context/spans and audit-event APIs; v1.8 adds `req_header_count` and `req_header_at` request-header enumeration for async/offloaded and WASM component host work; v1.9 adds the load-balancer policy provider interface (`register_lb_policy`, `mf_lb_policy_ops`, `mf_lb_request`, `mf_lb_candidate`); v1.10 adds cache store and cache policy providers (`register_cache_store`, `mf_cache_store_ops`, `register_cache_policy`, `mf_cache_policy_ops`, `mf_cache_policy_request`, `mf_cache_policy_response`, `mf_cache_decision`); v1.11 adds the asynchronous session store provider and consumer host API (`register_session_store`, `mf_session_store_ops`, `session_get`, `session_set`, `session_delete`); v1.12 adds upstream protocol providers (`register_upstream_protocol`, `mf_upstream_protocol_ops`, `mf_upstream_request`); v1.13 adds secret providers (`register_secret_provider`, `mf_secret_provider_ops`, host `secret_resolve` for `file:`, `env:` and module schemes) and TTL-aware shared KV increment (`kv_incr_ttl`); v1.14 adds optional crypto provider key generation (`mf_crypto_provider_ops.generate_key`) and host export/creation APIs (`crypto_public_key`, `crypto_generate_key`).
* Entry point: `const mf_module_desc *mf_module_entry_v1(uint32_t host_major,
  uint32_t host_minor)`. The host passes its ABI version; a module returns
  `NULL` when it does not support the host major/minor.
* The host accepts modules with `desc->abi_major == MF_ABI_MAJOR` and
  `desc->abi_minor <= MF_ABI_MINOR`.
* `mf_host_api` starts with `size`, `abi_major`, `abi_minor`; fields are
  append-only within major 1. Structs passed across the boundary start with
  `uint32_t size; uint32_t version;` (for example `mf_filter_ops`,
  `mf_codec_ops`, `mf_crypto_provider_ops`, `mf_wt_ops`). A module must not
  assume fields beyond its compiled `sizeof`.
* Enum values are append-only. Breaking layout or ownership changes require a
  new major entry symbol (`mf_module_entry_v2`).

## Ownership and errors

* All allocations crossing the boundary use host allocation (`host->alloc`,
  `host->free`, `host->strdup`) or buffers returned by an interface; core frees
  with `free()` for the first-party modules because host alloc maps to libc.
* Strings returned by request accessors are valid until the next header/path
  mutation on that request. Request/response handles are valid only during the
  request.
* `mf_status`: `MF_STATUS_OK`, `MF_STATUS_ERR`, `MF_STATUS_AGAIN` (reserved).
  `mf_flow`: `MF_FLOW_CONTINUE`, `MF_FLOW_MODIFIED`, `MF_FLOW_DENY` (request
  answered via `req_respond`, or response replacement), `MF_FLOW_ERROR`,
  `MF_FLOW_PAUSE` (async request hook suspended until `req_resume`).
* Errors use `mf_error { code; char message[256]; }`. Modules must not log
  secrets. Host logs `module: <message>` at the requested level.

## Host API surface (v1)

`mf_host_api` provides:

* memory (`alloc/realloc/free/strdup/wipe`);
* logging (`log(level, msg)`);
* registration (`register_filter`, `register_codec`, `register_crypto`,
  `register_wt`);
* request accessors (`req_method/target/path/query/host/client_ip/
  local_addr/protocol/sni/is_tls/body`), header get/set/add/remove and
  `req_header_count`/`req_header_at` enumeration (valid until the next header
  mutation/request end),
  `req_header_set_upstream`, `req_set_path` (rewrite path + upstream request
  line, query preserved), `req_respond`, `req_response_header`,
  `req_state`, `req_cleanup`;
* response accessors (`resp_status/set_status`, header get/set/add/remove,
  `resp_body`, `resp_body_set`);
* utilities (`mono_ms`, `sha256`, `hmac_sha256`, `rand_bytes`,
  `b64url_encode/decode`);
* blocking HTTP client (`http_request`, `http_response_free`) for module
  loader/background threads only (never call inside an event-loop hook);
  `http_request_ex` adds `http://`/`https://` (HTTP/1.1 or upgraded via
  `MF_HTTP_FLAG_HTTP2`), `h2c://` (cleartext HTTP/2 prior knowledge), and
  `h2://` (TLS with ALPN h2 required), plus CA-file/insecure TLS options,
  per-worker pooled HTTP/2 connections, HPACK (including dynamic table size
  updates), request/response flow control, GOAWAY retirement/stale retry,
  `on_status/on_header/on_body/on_trailer` streaming callbacks,
  `timeout_ms`, and cooperative `cancel_flag` cancellation;
* shared-memory arena (`shm_alloc`, `shm_free`, `shm_offset`, `shm_ptr`,
  `shm_size`, `shm_used`, `shm_lock`, `shm_unlock`): one per-instance SHM
  segment (`module_shm_size`, default 8 MiB) shared by all workers, with
  16-byte aligned allocations, block coalescing, exhaustion returning NULL,
  offset conversion and process-shared spinlock helpers;
* shared metrics (`metric_register`, `metric_add`, `metric_set`,
  `metric_observe`, `metric_get`): counter/gauge/histogram series with static
  labels, aggregated in SHM across workers and rendered on the Prometheus
  endpoint as `minnow_module_<name>` (histograms include `_bucket`, `_sum`,
  `_count`; default latency buckets in seconds);
* trace context and spans (`trace_context`, `trace_format`,
  `trace_inject_upstream`, `trace_span_start`, `trace_span_end`,
  `trace_span_count`, `trace_span_get`): W3C traceparent/tracestate
  extraction or generation per request, formatted traceparent injection into
  proxy/FastCGI upstream headers, child spans with start/end timestamps and
  status, queryable on the request;
* audit logging (`audit_event`): JSONL records appended to global `audit_log`
  with timestamp, module name, event/detail and request client/method/path;
* external crypto provider dispatch (`crypto_sign`, `crypto_verify`) plus key-provider extensions (`crypto_public_key` to export DER SubjectPublicKeyInfo and `crypto_generate_key` to create/persist a key pair using a generic algorithm name such as `EC-P256`, `RSA-2048` or `ML-DSA-65`);
* WebTransport helpers (`wt_open_stream`, `wt_send_stream`,
  `wt_send_datagram`) valid inside `mf_wt_ops` callbacks;
* shared cross-worker KV (`kv_get`, `kv_set`, `kv_delete`, `kv_incr`): small
  namespace/key store in shared memory (256-byte max value, optional TTL ms,
  atomic signed-64 increment), visible across workers and preserved across
  config reloads;
* async request hooks (`async_submit`, `req_resume`, `req_is_alive`):
  a request hook returns `MF_FLOW_PAUSE`, submits work with `async_submit`
  (run on the host worker thread pool; `done` executes on the event-loop
  thread), then calls `req_resume(req, flow)` from any thread to continue
  dispatch. `req_is_alive` checks whether the client is still connected.
  Paused requests are bounded by `module_timeout` (504 on expiry) and cleaned
  up if the client disconnects; paused requests work over HTTP/1.1, HTTP/2
  and HTTP/3 (HTTP/3 keeps the decoded request state alive across the pause,
  resumes routing/backend dispatch or module denial, and cancels cleanly on
  stream reset or QUIC connection close).

Other module concurrency (OTel export, ACME issuance, module-owned HTTP
clients) uses module threads started in `init`/`configure` and stopped in
`shutdown`. The host `http_request` helper may be called from a module thread
or from an `async_submit` worker; never call it directly on the event loop.
Crypto-provider callbacks (`crypto_sign`/`crypto_verify`) and `TLS_HELLO`
filters can run on the shared offload worker pool when external-key TLS
handshake offload is active (`tls_handshake_offload auto|on`); modules must
synchronize shared state and avoid event-loop-thread-only APIs in those
callbacks. The host pins the active module generation for the duration of the
handshake so hot reload cannot unload a provider mid-call.

## Interfaces

* **Filter** (`mf_filter_ops`): `phases` bitmask (`MF_FILTER_PHASE_REQUEST`,
  `AUTHN`, `AUTHZ`, `UPSTREAM`, `STREAM`, `TLS_HELLO`, `REQUEST_BODY`,
  `RESPONSE`, `LOG`), priority, optional `compile(m, site, global_text,
  site_text, &cfg)` and `free_site_cfg`, callbacks `on_request`, `on_authn`,
  `on_authz`, `on_upstream`, `on_stream`, `on_tls_hello`, `on_request_body`,
  `on_response`, `on_log`.
  Request phase runs after core API-gateway auth/transforms and before
  routing/builtins; `AUTHN` then `AUTHZ` run after the request phase in filter
  priority order (existing auth modules register on `AUTHN`); `UPSTREAM` runs
  after routing is resolved and before a proxy/FastCGI/WebSocket backend
  request is built. Request/authn/authz callbacks may pause (`MF_FLOW_PAUSE`)
  for async completion; upstream callbacks are synchronous and may deny or
  mutate request headers/path before backend dispatch. `STREAM` receives
  `mf_stream_chunk` for streaming HTTP response bodies (SSE, gRPC, streamed
  proxies/FastCGI, HTTP/1+2+3) and decoded WebSocket frames (H1/H3): HTTP body
  chunks are rewritten in place preserving length; WebSocket frame payloads
  may change length and are re-encoded with FIN/opcode/masking preserved.
  `TLS_HELLO` receives `mf_tls_hello` with parsed SNI and offered ALPN list
  during the handshake, can choose another loaded listener site (both
  backends) and select an offered ALPN protocol (OpenSSL backend).
  `REQUEST_BODY` receives non-buffered request-body chunks (`mf_stream_chunk`
  with direction REQUEST) from HTTP/2 and HTTP/3 DATA frames as they arrive;
  the callback may rewrite bytes in place (length unchanged), return
  `MF_FLOW_DENY` to reject with 403, or `MF_FLOW_ERROR` to fail the stream.
  Response phase runs on buffered proxy/FastCGI responses (HTTP/1 and HTTP/2;
  HTTP/3 path wired in `server.c`). `on_log` runs at request completion.
* **Load-balancer policy** (`mf_lb_policy_ops`): `name`, `select(m, req, candidates, count, &selected_index)`; registered during `init()` via `host->register_lb_policy`. Selected by global `lb_policy <name>` on proxy route pools; candidates carry healthy/active/weight metadata and policy errors fall back to built-in round-robin.
* **Cache store** (`mf_cache_store_ops`): optional proxy-response store selected by global `cache_store <name>`; `get(site_index, key, key_len, &data, &len)`, `put(site_index, key, key_len, data, len, ttl_sec)`, optional `del`, `purge(site_index)`, and `release(m, data)`. `get` returns 0 hit (buffer freed via `release` or host free), 1 miss, -1 error. Callbacks run on the event loop/admin flush thread and must not block; `cache_disk` persists entries asynchronously.
* **Cache policy** (`mf_cache_policy_ops`): selected by global `cache_policy <name>`; `decide(m, request, response, decision)` is called before storing a cacheable proxy response and may veto caching or override TTL (`cacheable`, `ttl_sec`; return non-zero for the core default). Request/response metadata includes method/target/host/path/client/site, status, raw response head, body size and configured site TTL. `cache_policy` ships `respect_headers` and `no_set_cookie`.
* **Secret provider** (`mf_secret_provider_ops`): scheme `name` plus synchronous `resolve(m, ref, out, cap, &len, &err)`; registered during `init()`. `host->secret_resolve(m, "scheme:rest", out, cap, &len)` resolves built-in `file:<path>` (trailing CR/LF trimmed), `env:<NAME>`, or a configured module provider. Secrets are NUL-terminated in caller buffer; callers wipe with `host->wipe`; host helpers never log secret values. `secret_vault` implements `vault:<path>#<field>` over the host HTTP client. `host->kv_incr_ttl(m, ns, key, delta, ttl_ms, &value)` atomically increments an int64 shared KV counter and sets/refreshes its expiry for cross-worker fixed-window counters (`ratelimit_shared`).
* **Session store** (`mf_session_store_ops`): selected by global `session_store <name>`; asynchronous `get(key, key_len, done, ud)`, `set(key, key_len, value, value_len, ttl_sec, done, ud)`, `del(key, key_len, done, ud)`. Providers return 0 when accepted (callback runs once on the event loop) or -1 on immediate error; `get` callbacks receive found=1/0/-1 with a value valid for the callback only. Consumers (other modules) use host `session_get`/`session_set`/`session_delete`; the core pins the provider module generation until completion. `session_redis` implements RESP over plain TCP or TLS on the host offload pool; `auth_oidc` browser mode stores one-time PKCE state and sessions through this API.
* **Upstream protocol** (`mf_upstream_protocol_ops`): selected by route directive `upstream <protocol> <prefix> <address>`. `build_request(m, req, &out, &out_len)` returns native protocol request bytes; `response_open(m, req)` creates per-connection decoder state; `response_feed(m, state, in, in_len, &out, &out_len, &done)` and `response_eof(...)` convert raw upstream bytes into HTTP/1.x response bytes (`done` on completion); `response_close` frees state. `req` exposes method/target/path/query/host/client/server addresses, client keep-alive, raw HTTP/1 request head and buffered body. `scgi`, `uwsgi` and `ajp` modules implement their protocols on this hook.
* **Codec** (`mf_codec_ops`): `name` (`br`, `zstd`) + `encode(in, len, level,
  &out, &out_len)`; registered codecs are used by the static cache dynamic
  compression path.
* **Crypto provider** (`mf_crypto_provider_ops`): `name`, `sign`, `verify`,
  `random`, optional `public_key`, optional `generate_key`; generic key-URI
  based. Provider URIs name the key material (for PKCS#11: `token=`, `slot=`,
  `slot_id=`, `id=`, `label=`). `generate_key(m, key_uri, alg, err)` creates
  and persists a key pair for a generic key-family name (`EC-P256/384/521`,
  `RSA-2048/3072/4096`, `ML-DSA-44/65/87`); `public_key` returns DER
  SubjectPublicKeyInfo. The `pkcs11` module is only a provider; no
  consumer-specific logic lives in it. Consumers reach it via host
  `crypto_sign`/`crypto_verify`/`crypto_public_key`/`crypto_generate_key`.
  Provider callbacks may be invoked from the offload pool for TLS
  external-key handshake offload and from admin/background threads; they must
  be thread-safe with respect to shared module state.
* **WebTransport handler** (`mf_wt_ops`): `on_stream(session_id, stream_id,
  is_uni, data, len, fin)`, `on_datagram(session_id, data, len)`; when a
  handler is registered it overrides the core demo fallback.

## Build contract

```sh
cc -O2 -fPIC -fvisibility=hidden -Iinclude -shared \
   -Wl,-z,now -Wl,-z,relro -o libminnow_mod_foo.so foo.c [optional libs]
printf 'name=foo\nsha256=%s\n' "$(sha256sum libminnow_mod_foo.so | cut -d' ' -f1)" \
   > libminnow_mod_foo.so.manifest
```

The module must export only `mf_module_entry_v1` (plus any symbols required by
optional dependencies), must not call `exit()`, must catch C++ exceptions at
the boundary, and must not retain request pointers after callbacks return
(except paused requests, which stay valid until `req_resume`).

## Signed manifests

A `.manifest` file may contain `name=`, `sha256=` and optional:
`sig=ed25519:<base64>` plus `key_id=<id>`. The Ed25519 signature covers the
canonical payload `name=<name>\nsha256=<sha256 hex>\n`. Trust keys are read from
`module_trust_dir` directories, `$MF_MODULE_TRUST_DIR` (colon-separated), and
`/etc/minnow/trusted-keys.d`; each regular file holds a raw 32-byte Ed25519
public key, 64 hex chars, base64, or a PEM SubjectPublicKeyInfo. The manifest
`key_id` matches the key filename (with `.pub`/`.key` stripped) or all keys are
tried when omitted. Invalid signatures are always rejected; hash-only
manifests are accepted for compatibility unless `require_signed_modules 1` is
set. `scripts/sign_module_manifest.sh` signs manifests with OpenSSL 3+.
