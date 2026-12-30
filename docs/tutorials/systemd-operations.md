# systemd Operations and Runtime Control

## Goal

Run Arremon as a supervised systemd service with readiness notification,
safe validation before start, graceful shutdown, live reloads, runtime control,
logging/rotation and maintenance pause/drain operations.

## Prerequisites

- Installed binary at `/usr/local/bin/arremon` and config at
  `/etc/arremon/arremon.conf` (see [Static site on a VPS](static-site-vps.md)).
- systemd-based Linux with root/sudo.
- A dedicated service user, for example:

  ```sh
  sudo useradd --system --no-create-home --shell /usr/sbin/nologin arremon
  sudo install -d -o arremon -g arremon /var/log/arremon
  ```

## 1. Configuration for a service

```nginx
# /etc/arremon/arremon.conf
workers 2
max_connections 4096
shutdown_grace 15
admin_listen /run/arremon/admin.sock
log_file /var/log/arremon/access.log
log_rotate_size 50m
log_rotate_count 5
user arremon
group arremon

server {
    listen 0.0.0.0:80
    server_name example.com
    root /var/www/example
    index index.html
    health_path /healthz
    cache_size 8m
    cache_revalidate 1
    cache_max_age 300
}
```

The master binds listeners and supervises workers; `user`/`group` drop worker
privileges after startup. The admin socket is mode `0600`; keep it on a local
filesystem.

## 2. Install a hardened unit

The repo ships a minimal [`scripts/arremon.service`](../../scripts/arremon.service)
(`Type=notify`). A production-oriented example:

```ini
[Unit]
Description=Arremon web server
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStartPre=/usr/local/bin/arremon -t /etc/arremon/arremon.conf
ExecStart=/usr/local/bin/arremon /etc/arremon/arremon.conf
ExecReload=/usr/local/bin/arremon --admin /run/arremon/admin.sock reload /etc/arremon/arremon.conf
RuntimeDirectory=arremon
RuntimeDirectoryMode=0755
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

`RuntimeDirectory=arremon` creates `/run/arremon` for the admin socket.
Arremon sends `READY=1`, `RELOADING=1`/`READY=1` and `STOPPING=1` via
`NOTIFY_SOCKET` without linking libsystemd. If you prefer running the master as
non-root, use `User=arremon`, `Group=arremon`,
`AmbientCapabilities=CAP_NET_BIND_SERVICE` (and
`CapabilityBoundingSet=CAP_NET_BIND_SERVICE`) for ports below 1024, and omit
conflicting `user`/`group` directives.

```sh
sudo install -m 644 scripts/arremon.service /etc/systemd/system/arremon.service
# (edit the unit as above, or use a drop-in)
sudo systemctl daemon-reload
sudo systemctl enable --now arremon
systemctl status arremon
```

Always run `arremon -t /etc/arremon/arremon.conf` before restart or deploy; it
validates configuration, TLS material and module manifests before binding.

## 3. Runtime control and reloads

```sh
SOCK=/run/arremon/admin.sock
sudo arremon --admin "$SOCK" ping
sudo arremon --admin "$SOCK" list
sudo arremon --admin "$SOCK" status example.com
sudo arremon --admin "$SOCK" stats
sudo arremon --admin "$SOCK" conns

sudo arremon --admin "$SOCK" reload /etc/arremon/arremon.conf
sudo arremon --admin "$SOCK" log_level debug
sudo arremon --admin "$SOCK" log_format json
sudo arremon --admin "$SOCK" cache flush example.com
sudo arremon --admin "$SOCK" acme list
```

If `admin_token` is configured, pass `token <secret>` before the command or
set `MF_ADMIN_TOKEN` in the environment. `MFWS_ADMIN` can select the socket
instead of `--admin`.

**Live reload** is zero-downtime and staged across all workers: per-site roots,
routes, headers, redirects, roots, logging, certificate/key/CRL/client-CA
paths and module generations can change. Listener layout, worker count,
process-wide limits, cache/timing limits and TLS policy require a restart.
Failed module/config compilation aborts the transaction and keeps the old
config active everywhere. `SIGHUP` only reopens log files; it does **not**
reload configuration.

## 4. Maintenance and graceful shutdown

```sh
sudo arremon --admin "$SOCK" pause example.com    # new requests -> 503
sudo arremon --admin "$SOCK" drain example.com    # block new work for drain
sudo arremon --admin "$SOCK" resume example.com
sudo arremon --admin "$SOCK" undrain example.com
sudo systemctl stop arremon                       # graceful drain + exit
sudo arremon --admin "$SOCK" quit                 # same via control socket
```

`SIGTERM`, `SIGINT`, `SIGUSR1` and `quit` stop accepting new requests and
drain in-flight work up to `shutdown_grace` seconds. `/healthz` returns `503`
while paused/draining and `arremon ping` checks the control socket.

## 5. Logs and rotation

- Logs go to stderr by default (captured by journald): `journalctl -u arremon -f`.
- With `log_file`, built-in rotation uses `log_rotate_size`/`log_rotate_count`.
- For external log rotation, rotate the file and send `SIGHUP` to the master
  (`systemctl kill -s HUP arremon`) to reopen it.
- Use `log_format json` for structured request logs (including latency fields)
  and `audit_log` for JSONL module audit events.

## Troubleshooting

- **`systemctl start` hangs/fails**: `Type=notify` waits for `READY=1`; check
  `journalctl -u arremon -n 100` and run `arremon -t` manually as the service
  user to see the startup error.
- **Permission denied on admin socket**: check `/run/arremon` ownership and
  whether `sudo` is needed for the mode-0600 socket; confirm the path in the
  config matches `--admin`.
- **Config change requires restart**: compare against the reload-preserved
  list above; listeners, `workers`, `max_connections`, cache/timing limits and
  TLS policy need `systemctl restart arremon`.
- **Certificate renewal**: the master watches the first site’s `tls_cert`
  mtime every 60 seconds, triggers a zero-downtime reload and runs
  `acme_renew_hook` if configured. Ensure `ExecReload` exists if your hook
  calls `systemctl reload arremon`.
- **Non-root port 80/443 failure**: grant `CAP_NET_BIND_SERVICE` via systemd
  ambient capabilities or keep the master privileged with `user`/`group`
  worker drops.

## Related

- [Operations guide](../OPERATIONS.md)
- [Configuration reference](../CONFIG.md)
- [`scripts/arremon.service`](../../scripts/arremon.service)
- [TLS and ACME](tls-acme.md)
- [Static site on a VPS](static-site-vps.md)
