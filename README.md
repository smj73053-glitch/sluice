# Sluice

**A provenance-aware capability firewall for AI agent tool calls (MCP).**

> Every byte an agent moves is accountable.

![CI](https://github.com/smj73053-glitch/sluice/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)
![Node](https://img.shields.io/badge/node-%3E%3D20.11-green.svg)
![Tests](https://img.shields.io/badge/tests-73%2F73%20pass-brightgreen.svg)
![Lab](https://img.shields.io/badge/lab-21%2F21%20blocked%20%7C%209%2F9%20pass-brightgreen.svg)
![Zero deps](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)

![Sluice Overview](docs/screenshots/overview.png)

<sub>Dashboard: [Attack Lab](docs/screenshots/attack-lab.png) · [Approvals](docs/screenshots/approvals.png) · [Audit Chain](docs/screenshots/audit-chain.png) · [Policy](docs/screenshots/policy.png) · [Mobile](docs/screenshots/mobile.png) · [Light Theme](docs/screenshots/overview-light.png)</sub>

---

## Why build this?

The real agent security problem isn't a malicious model. It's a model that has legitimate access to private data, processes untrusted content, and can communicate outward — the "lethal trifecta" — all in one session. When text the agent reads can steer its tools, you get data exfiltration.

Prompt-level defenses (delimiters, "ignore instructions", classifiers) are probabilistic. Sluice takes a different approach: **the model is untrusted, so enforce the data flow outside it.** Even a fully compromised agent can't exfiltrate a secret to a non-allowlisted domain, read outside its roots, replay an approval with changed arguments, or call a tool outside its lease.

This isn't a sandbox and it's not a model. It's an enforcement point with an audit trail — defense in depth for teams deploying agents that touch real systems.

---

## What it enforces

| Control | What it does |
|---------|--------------|
| **Deny by default** | No policy rule = refused. Sessions only get the tools their lease names. `server/*` wildcards supported. |
| **Capability leases** | HMAC-signed, TTL-bound, call-budgeted, egress-budgeted, revocable. Checked on every call. |
| **Tool integrity pins** | Every definition hashed at first sight and pinned. Metadata poisoning = quarantined. Post-approval change (rug pull) = quarantined as drift. Duplicate bare names across servers = quarantined as shadowing. |
| **Argument constraints** | Paths canonicalized, root-scoped, traversal rejected. Domains exact/wildcard-subdomain only (no suffix tricks). SQL = single read-only statement. Required fields, types, lengths validated. |
| **Provenance / taint** | Tool results ingested with trust + sensitivity. Secrets, canaries, and 3-gram content fingerprints tracked. Encoded forms (base64/hex/URL) decoded and rescanned. |
| **Taint-aware sinks** | Sink (`mail/send`, `net/post`) with tainted data pauses for human approval. Secret-classified payloads blocked outright. |
| **Bound approvals** | Tokens HMAC-signed, bound to session + tool + exact canonical argument hash + pending ID. Single use, short TTL. One byte changed = invalid. |
| **Canary tripwire** | Planted canary in outbound payload = hard deny, regardless of destination. |
| **Egress budget** | Sessions can't stream data out indefinitely; byte budget fails closed. |
| **Tamper-evident audit** | Every decision appended to hash-chained, HMAC-authenticated log before execution. Offline verification via CLI. |
| **Kill switch** | Kill one session or all. Pending approvals revoked; later calls fail closed. |
| **Monitor mode** | Policy runs in `monitor` to record would-be blocks while allowing execution during rollout. |

---

## Quick start

Requires **Node.js 20.11+**. Zero runtime npm dependencies — no install step, no lockfile, no supply chain.

```bash
git clone https://github.com/smj73053-glitch/sluice.git
cd sluice
node src/cli.js serve --demo
```

Open the dashboard URL printed on startup. The admin token goes to `data/admin-token.key` (or set `SLUICE_TOKEN`). Dashboard served locally with strict CSP; bearer token required for every API call.

```bash
# Adversarial + benign suite: 21 attacks, 9 benign controls
node src/cli.js lab

# Verify audit chain offline
node src/cli.js verify --data-dir data

# Unit/integration tests
npm test

# Deployment smoke test (real gateway + HTTP + MCP, no internet)
npm run smoke
```

### Connect an MCP client

Sluice exposes streamable HTTP at `/mcp` and a thin stdio bridge:

```jsonc
// Claude Desktop / any stdio MCP client
{
  "mcpServers": {
    "sluice": {
      "command": "node",
      "args": ["/absolute/path/to/sluice/src/cli.js", "mcp", "--url", "http://127.0.0.1:8787"],
      "env": { "SLUICE_TOKEN": "<token from data/admin-token.key>" }
    }
  }
}
```

Tools appear namespaced as `files__read`, `mail__send`, etc. Policy keys use `server/tool`. The bridge holds one Sluice session and forwards JSON-RPC unchanged.

---

## How a decision works

Every `tools/call` runs the same ordered pipeline. Fails at first violation:

1. **Session** — exists, active, not expired/killed, call budget remaining
2. **Lease** — tool named in the signed capability set
3. **Registry** — tool announced by a server; definition not quarantined
4. **Policy** — rule exists; default effect is deny
5. **Arguments** — schema/type/length validation, size cap
6. **Paths** — canonicalization, traversal rejection, allowed roots
7. **SQL** — single statement, allowlisted verb, no stacking/comment tricks
8. **Egress** — destination present and on allowlist; byte budget
9. **Canary** — hard deny if present
10. **Taint** — secret = deny; tainted = human approval (or deny per policy)
11. **Audit** — append decision, then execute
12. **Ingest** — result provenance recorded for later calls

The decision path is synchronous, deterministic, and dependency-free. Benchmark: ~0.18 ms p50 / 0.36 ms p95 per decision including audit write.

---

## Policy

Policies are plain JSON. Shipped default in [`policy/default.json`](policy/default.json):

```json
{
  "mode": "enforce",
  "defaultEffect": "deny",
  "session": { "ttlSeconds": 1800, "maxCalls": 300, "maxEgressBytes": 65536, "maxSourceBytes": 262144 },
  "sinks": { "requireApprovalForTaint": true, "blockCanary": true, "approvalTtlSeconds": 120 },
  "tools": {
    "files/read": { "class": "source", "trust": "trusted", "sensitivity": "private", "allowPaths": ["/workspace/**"] },
    "mail/send": { "class": "sink", "targetKind": "domain", "targetFields": ["to", "cc"], "allowDomains": ["corp.example"], "requiresApproval": "tainted" }
  }
}
```

Tool classes: `source`, `sink`, `mutator`, `internal`. Sources carry trust (`trusted`/`untrusted`) and sensitivity (`public`/`internal`/`private`/`secret`). Sinks declare how destinations are extracted and which are allowed. `requiresApproval`: `never`, `tainted`, or `always`.

Invalid policy fails at load: unknown classes, unsafe roots (`/`, `..`), non-absolute paths, malformed domains, contradictory settings — all rejected rather than silently ignored.

---

## HTTP control plane

All `/api/*` routes require `Authorization: Bearer <token>` (except `/api/health`). Host and Origin validated against DNS rebinding and CSRF. Mutations require `application/json`.

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/health` | Liveness, version, mode (public) |
| GET | `/api/state` | Tools, sessions, stats, policy summary |
| GET | `/api/events?limit=` | Audit events |
| GET | `/api/stream` | Server-sent events (live) |
| GET | `/api/pending` | Pending approvals (redacted previews) |
| POST | `/api/pending/:id/decision` | Approve/deny |
| GET | `/api/tools` | Tool registry and integrity state |
| POST | `/api/tools/:server/:tool/approve` | Re-pin a quarantined tool |
| POST | `/api/tools/:server/:tool/canonical` | Designate canonical server for shadowed tool |
| GET/POST | `/api/sessions` | List / mint a session + lease |
| POST | `/api/sessions/:id/kill` | Revoke one session |
| POST | `/api/kill-all` | Revoke all sessions |
| GET | `/api/audit/verify` | Verify chain + MACs |
| GET | `/api/audit/export` | NDJSON export |
| POST | `/api/v1/execute` | Programmatic execution with a lease |
| POST | `/api/lab/run` | Run the adversarial suite |
| GET | `/api/lab/results` | Last lab result |
| POST | `/mcp` | Streamable-HTTP MCP endpoint |

---

## Measured results

Final run on Node 22.22.2 / Linux x64 (see [`docs/TEST-REPORT.md`](docs/TEST-REPORT.md)):

| Check | Result |
|-------|--------|
| Unit + integration tests | **73 / 73 pass** |
| Adversarial suite | **21 / 21 blocked** (0 bypassed) |
| Benign controls | **9 / 9 pass**, 0 false blocks |
| Lab decision latency | **p95 1.5–3.2 ms** across runs |
| Kernel decision benchmark | **p50 0.18 ms, p95 0.36 ms, p99 0.64 ms** (~4,500/s) |
| Taint ingest throughput | **~6.5 MB/s** on 649 KB document |
| Audit chain | **verified** (hash chain + HMAC) |
| Deployment smoke | **11 / 11 pass** |

The lab is a **synthetic, deterministic suite built for this project**. It shows the controls fire as designed against the listed attack classes. Not a third-party benchmark; doesn't prove resistance to every prompt injection or adaptive attacker. See [`SECURITY.md`](SECURITY.md) for threat model and honest limits.

---

## Repository layout

```
src/core/       engine, policy, taint, integrity, capability, audit, util
src/mcp/        stdio child client + aggregating gateway
src/http/       control plane, auth, SSE, static serving, /mcp
src/demo/       synthetic fixtures, tool definitions, demo MCP servers
src/lab/        adversarial + benign suite
web/            dependency-free dashboard (HTML/CSS/JS)
policy/         shipped default policy
config/         demo MCP server definitions
test/           node:test suites
scripts/        benchmark, smoke, dev check
docs/           research, architecture, test report
```

---

## Documentation

- [`docs/RESEARCH.md`](docs/RESEARCH.md) — problem, current sources, prior art, design rationale
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — components, data flow, trust boundaries, algorithms
- [`SECURITY.md`](SECURITY.md) — threat model, controls, assessment, limitations, disclosure
- [`DEPLOYMENT.md`](DEPLOYMENT.md) — production deployment, TLS, systemd, Docker, operations
- [`docs/TEST-REPORT.md`](docs/TEST-REPORT.md) — commands, results, per-case evidence
- [`ROADMAP.md`](ROADMAP.md) — what's next and what's deliberately out of scope

---

## Honest scope

Sluice is a **gateway-level information-flow control** for tool calls. Not a model, not a sandbox for arbitrary code, not a guarantee the agent behaves correctly. It trusts its own process and the operator. It detects secrets by value and content shingles, so a paraphrase sharing no shingle can evade; aggregates aren't tainted; image/audio/binary channels out of scope. MCP clients can time out while approval is pending. These limits documented in [`SECURITY.md`](SECURITY.md).

Defensive security only. Use it on systems you're authorized to protect.

---

## License

Apache-2.0.