# Deployment guide

Sluice is a long-running Node.js service. It fronts one or more MCP servers,
enforces policy on every tool call, and serves a local control plane. This guide
covers a production deployment behind TLS, with systemd or Docker, plus the
operational tasks that keep the guarantees meaningful.

**Requirements**

- Node.js **20.11+** (Node 22 LTS recommended). No npm install, no runtime
  dependencies.
- A dedicated unprivileged user.
- A writable data directory (`0700`) for the audit log, pins, and keys.
- Loopback or private network access. TLS termination is required off-host.

---

## 1. Install

```bash
sudo useradd --system --home /var/lib/sluice --shell /usr/sbin/nologin sluice
sudo install -d -o sluice -g sluice -m 0700 /var/lib/sluice /etc/sluice

sudo install -d -o root -g root -m 0755 /opt/sluice
sudo cp -r src web policy config package.json /opt/sluice/
sudo chown -R root:root /opt/sluice
```

The application is read-only at runtime. Only `--data-dir` is writable.

Generate the admin token once and store it outside the repo:

```bash
openssl rand -hex 32 | sudo tee /etc/sluice/admin-token >/dev/null
sudo chown root:sluice /etc/sluice/admin-token
sudo chmod 0640 /etc/sluice/admin-token
```

Sluice also accepts `SLUICE_TOKEN`; if neither is set it generates
`<data-dir>/admin-token.key` on first start. For production, prefer an explicit
secret managed by your platform.

---

## 2. Configure servers and policy

MCP servers are declared in a JSON file (see `config/servers.json`):

```json
{
  "servers": [
    {
      "name": "files",
      "command": "node",
      "args": ["/opt/sluice/src/demo/mcp-server.js", "--server", "files"],
      "env": { "NODE_ENV": "production" }
    }
  ]
}
```

- `name` becomes the tool namespace (`files__read`) and the policy prefix
  (`files/read`). It must be stable; changing it changes every tool name.
- `command` is spawned directly (no shell). Keep `args` as an array.
- Relative `args` beginning with `src/` are resolved against the Sluice root;
  use absolute paths for anything else.
- Child processes inherit the environment plus any `env` map. Do not put secrets
  in the config if the file is readable by others.

The policy is validated at startup. Start from `policy/default.json`, then
narrow it:

```json
{
  "mode": "enforce",
  "defaultEffect": "deny",
  "tools": {
    "files/read": {
      "class": "source", "trust": "trusted", "sensitivity": "private",
      "allowPaths": ["/srv/agent/workspace/**"]
    },
    "mail/send": {
      "class": "sink", "targetKind": "domain",
      "targetFields": ["to", "cc"],
      "allowDomains": ["your-company.example"],
      "requiresApproval": "tainted"
    }
  }
}
```

**Do not run `serve` without `--config` in production.** With no config, Sluice
falls back to the demo server set and demo canaries. Always pass `--config`.

Validate a policy before restarting:

```bash
node --input-type=module -e "
  import { loadPolicy } from './src/core/policy.js';
  console.log(loadPolicy('/etc/sluice/policy.json').mode);
"
```

---

## 3. Run

```bash
sudo -u sluice env \
  SLUICE_TOKEN="$(sudo cat /etc/sluice/admin-token)" \
  SLUICE_ALLOWED_ORIGINS="https://sluice.example.com" \
  node /opt/sluice/src/cli.js serve \
    --host 127.0.0.1 --port 8787 \
    --data-dir /var/lib/sluice \
    --config /etc/sluice/servers.json \
    --policy /etc/sluice/policy.json \
    --approval-timeout 120000
```

Flags:

| Flag | Default | Notes |
|---|---|---|
| `--host` | `127.0.0.1` | Keep on loopback behind a proxy |
| `--port` | `8787` | |
| `--data-dir` | `./data` | Must be `0700` |
| `--config` | demo config | Required for production |
| `--policy` | `policy/default.json` | |
| `--approval-timeout` | `120000` ms | Keep below client timeout |
| `--demo` | auto when no config | Never in production |

Environment:

| Variable | Purpose |
|---|---|
| `SLUICE_TOKEN` | Admin bearer token; overrides the token file |
| `SLUICE_ALLOWED_ORIGINS` | Comma-separated exact origins for a reverse proxy, e.g. `https://sluice.example.com`. Extends the Host and Origin allowlists; it never disables them. |

The startup banner prints the dashboard URL with the token. Treat that output as
a secret; it is written to the service log if you use a process manager.

---

## 4. TLS reverse proxy

The control plane validates `Host` and `Origin`. When proxying:

- The browser's `Origin` must be listed in `SLUICE_ALLOWED_ORIGINS`.
- The upstream `Host` header must be the public host (or the proxy must target a
  loopback host that is allowlisted). Both are handled by setting `Host` to
  `$host` and listing the origin.

### nginx

```nginx
server {
    listen 443 ssl http2;
    server_name sluice.example.com;

    ssl_certificate     /etc/letsencrypt/live/sluice.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sluice.example.com/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000" always;

    client_max_body_size 2m;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 180s;
        proxy_buffering off;          # SSE and MCP
    }
}
```

### Caddy

```caddyfile
sluice.example.com {
    reverse_proxy 127.0.0.1:8787 {
        header_up Host {host}
        flush_interval -1
    }
}
```

The admin token is a bearer credential. Do not put it in URLs that reach proxy
logs. The dashboard accepts `#token=...` (fragment, never sent to the server)
and stores it in `sessionStorage`; bookmark the URL only on trusted machines.

**Without a proxy**, bind to loopback and use an SSH tunnel:

```bash
ssh -L 8787:127.0.0.1:8787 ops@host
# then http://127.0.0.1:8787/
```

This needs no origin configuration.

---

## 5. systemd

`/etc/systemd/system/sluice.service`:

```ini
[Unit]
Description=Sluice MCP capability firewall
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sluice
Group=sluice
EnvironmentFile=/etc/sluice/env
ExecStart=/usr/bin/node /opt/sluice/src/cli.js serve \
  --host 127.0.0.1 --port 8787 \
  --data-dir /var/lib/sluice \
  --config /etc/sluice/servers.json \
  --policy /etc/sluice/policy.json
Restart=on-failure
RestartSec=2
TimeoutStopSec=15

# Hardening
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/sluice
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
```

`/etc/sluice/env` (mode 0600, owner root):

```ini
SLUICE_TOKEN=replace-with-a-32-byte-hex-secret
SLUICE_ALLOWED_ORIGINS=https://sluice.example.com
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now sluice
sudo systemctl status sluice
journalctl -u sluice -f
```

Notes:

- `MemoryDenyWriteExecute=true` is safe for Node on x64/arm64 with modern V8
  (JIT uses RW then RX); if your runtime rejects it, drop that line.
- `ProtectSystem=strict` makes the install read-only; the data dir is the only
  writable path. If your MCP servers write elsewhere, add their paths.

---

## 6. Docker

`Dockerfile`:

```dockerfile
FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY web ./web
COPY policy ./policy
COPY config ./config
RUN addgroup -S sluice && adduser -S -G sluice sluice \
 && mkdir -p /data && chown sluice:sluice /data
USER sluice
ENV NODE_ENV=production
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s \
  CMD node -e "fetch('http://127.0.0.1:8787/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["node", "src/cli.js", "serve", "--host", "0.0.0.0", "--port", "8787", "--data-dir", "/data", "--config", "/app/config/servers.json"]
```

```bash
docker build -t sluice:1.0.0 .
docker run --rm -p 127.0.0.1:8787:8787 \
  -e SLUICE_TOKEN="$TOKEN" \
  -e SLUICE_ALLOWED_ORIGINS="https://sluice.example.com" \
  -v sluice-data:/data \
  sluice:1.0.0
```

If a proxied deployment runs the container with `--host 0.0.0.0`, the internal
port still requires the token and Host/Origin checks. Prefer publishing to
loopback only (`-p 127.0.0.1:8787:8787`) and terminating TLS outside.

---

## 7. Connect MCP clients

### Streamable HTTP

Point the client at `https://sluice.example.com/mcp` with
`Authorization: Bearer <admin-token>` (or a dedicated token if you front it with
an auth proxy). The `Mcp-Session-Id` header returned by `initialize` must be
echoed on later requests, as the MCP spec requires.

### stdio bridge

```jsonc
{
  "mcpServers": {
    "sluice": {
      "command": "node",
      "args": ["/opt/sluice/src/cli.js", "mcp",
               "--url", "http://127.0.0.1:8787"],
      "env": { "SLUICE_TOKEN": "<token>" }
    }
  }
}
```

The bridge reads the token from `SLUICE_TOKEN`, `--token`, or
`<data-dir>/admin-token.key`. It holds one session per bridge process.

---

## 8. Operations

### Verify the audit chain

```bash
sudo -u sluice node /opt/sluice/src/cli.js verify --data-dir /var/lib/sluice
```

Exit code is non-zero on a broken chain or MAC failure. Run it on a timer and
alert on failure.

### Export

```bash
curl -H "Authorization: Bearer $TOKEN" \
  https://sluice.example.com/api/audit/export > audit-$(date +%F).jsonl
```

Ship the export (or at least the head hash from `/api/state`) to an append-only
external sink. Without an external anchor, an attacker who steals
`data/secret.key` can forge a consistent history.

### Backups

Back up, in this order of sensitivity:

1. `secret.key` — store offline; it authenticates leases, approvals and audit.
2. `audit.jsonl` — the evidence.
3. `pins.json` — supply-chain trust decisions.
4. `admin-token.key` / `SLUICE_TOKEN`.

Do not store the key and the log together on the same untrusted host if you can
avoid it. Test restoration in a staging environment.

### Key rotation

Rotating `secret.key` invalidates outstanding leases and approvals (good) but
also makes **old audit records fail MAC verification** with the new key. Archive
the old key with the old log, or keep a keyring (roadmap). Plan rotation during
a maintenance window, and document which key verifies which segment.

### Monitoring

Alert on:

- `audit write failed` on stderr
- `canary.hit`
- `tool.drift`, `tool.quarantined`, `tool.shadowed`
- spikes in `call.denied` or `approval.denied`
- `/api/audit/verify` failure
- process restarts (in-memory sessions are lost)

### Rate limits

The HTTP layer applies a coarse per-IP limit (1,200 requests/minute) and a 2 MiB
request body cap. For internet-facing deployments, add a proxy-level rate limit
and authentication layer in front.

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `421 host_not_allowed` | Proxy forwards a different `Host` | Set `proxy_set_header Host $host`; add the origin to `SLUICE_ALLOWED_ORIGINS` |
| `403 cross_origin_denied` | Browser `Origin` not allowlisted | Add exact `https://host` to `SLUICE_ALLOWED_ORIGINS` |
| `401 unauthorized` | Missing/wrong token | Check `SLUICE_TOKEN` and the client header |
| `502 server X is not connected` | MCP child failed to start | Check `--config`, command paths, child stderr |
| `-32002 approval_timeout` | No human decision within the wait | Raise `--approval-timeout` and client timeout; approve in the dashboard |
| MCP client sees no tools | All tools quarantined or no session | Check `/api/tools`; refresh the client tool list |
| `EADDRINUSE` | Port already bound | Change `--port` or stop the other process |
| Audit verify fails after restart | Log truncated/tampered or wrong key | Restore from backup; investigate the failing index |
| Policy won't start | Invalid rule | Read the startup error; validate with `loadPolicy` |

---

## 10. Upgrade

1. Stop the service.
2. Back up `/var/lib/sluice`.
3. Replace `/opt/sluice` (read-only code).
4. Review `policy/default.json` for new fields; merge manually.
5. Start, run `verify`, run the smoke test against a staging copy.
6. Re-pin tools only if you have reviewed the new definitions.

Sessions do not survive a restart; clients reconnect and receive a new session
and lease. Pins and audit persist.

---

## 11. Production readiness checklist

- [ ] Node 20.11+ / 22 LTS, dedicated user, `data/` 0700
- [ ] `SLUICE_TOKEN` is high entropy and not in shell history or image layers
- [ ] TLS terminated; control plane on loopback
- [ ] `SLUICE_ALLOWED_ORIGINS` set to the exact public origin
- [ ] `--config` and `--policy` point at reviewed files
- [ ] `mode: enforce` (monitor only during tuning)
- [ ] Narrow `allowDomains`, `allowPaths`, tool set
- [ ] High-impact sinks set to `requiresApproval: always`
- [ ] Pins pre-provisioned for third-party servers
- [ ] Audit verified on a timer; head hash shipped externally
- [ ] Alerts for canary/drift/quarantine/audit failure
- [ ] Backups tested; key and log stored separately
- [ ] Client timeouts aligned with approval TTL
- [ ] Rate limit and auth proxy in front if internet-facing
