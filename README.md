# Sluice

**A provenance-aware capability firewall for AI agent tool calls.**

> Every byte an agent moves is accountable.

Sluice sits between an AI agent and the MCP servers it can call. It decides, per
call, whether data may move from where it came from to where it is going — before
the downstream server ever sees the request. Everything is deny-by-default,
capability-scoped, and recorded in a tamper-evident audit chain.

The name is deliberate: a sluice is a gate that controls the flow of water. This
one controls the flow of data through an agent.

```
Agent / MCP client
        │  stdio (thin bridge) or streamable HTTP
        ▼
┌───────────────────────────────────────────────┐
│ Sluice                                        │
│  • capability leases      • tool hash pins    │
│  • argument constraints   • provenance/taint  │
│  • human approvals        • canary tripwires  │
│  • hash-chained audit     • kill switch       │
└───────────────────────────────────────────────┘
        │  namespaced MCP tools (server__tool)
        ▼
web │ files │ mail │ net │ db │ shell │ calendar
```

![Sluice overview](docs/screenshots/overview.png)

<sub>Dashboard: [attack lab](docs/screenshots/attack-lab.png) ·
[approvals](docs/screenshots/approvals.png) ·
[audit chain](docs/screenshots/audit-chain.png) ·
[policy](docs/screenshots/policy.png) ·
[mobile](docs/screenshots/mobile.png) ·
[light theme](docs/screenshots/overview-light.png)</sub>

## Why this exists

The dominant agent security failure is not a malicious model. It is a model with
legitimate access to private data, untrusted content, and a way to communicate
outward — the **lethal trifecta** — being steered by text it was asked to
process. The same shape appears in MCP tool poisoning, rug pulls, and
over-permissioned "excessive agency" integrations.

Prompt-level defenses (delimiters, "ignore injected instructions", classifier
filters) are probabilistic. Sluice takes a different position: **the model is
untrusted, and the data flow is enforced outside it.** Even a fully compromised
agent cannot exfiltrate a secret to a non-allowlisted domain, read outside its
roots, replay an approval with new arguments, or call a tool outside its lease.

This is not a sandbox and not a model. It is an enforcement point with an audit
trail — defense in depth for teams deploying agents that touch real systems.

## What is enforced

| Control | Behaviour |
|---|---|
| **Deny by default** | A tool with no policy rule is refused. A session only gets the tools its lease names. `server/*` wildcards are supported. |
| **Capability leases** | Sessions are HMAC-signed, TTL-bound, call-budgeted, egress-budgeted and revocable. Leases are checked on every call. |
| **Tool integrity pins** | Every tool definition is hashed at first sight and pinned. Metadata poisoning is quarantined; a post-approval change (rug pull) is quarantined as drift; duplicate bare names across servers are quarantined as shadowing. |
| **Argument constraints** | Paths are canonicalized, root-scoped and traversal-rejected. Domains are exact/wildcard-subdomain only, with no suffix trick. SQL is restricted to a single read-only statement. Required fields, types and lengths are validated. |
| **Provenance / taint** | Tool results are ingested with trust and sensitivity. Secrets, canaries and content 3-gram fingerprints are tracked; encoded forms (base64/hex/URL) are decoded and rescanned. |
| **Taint-aware sinks** | A sink (`mail/send`, `net/post`) called with tainted data pauses for a human approval. Secret-classified payloads are blocked outright. |
| **Bound approvals** | Approval tokens are HMAC-signed and bound to session + tool + exact canonical-argument hash + pending id. Single use, short TTL. Changing one byte of the arguments invalidates the approval. |
| **Canary tripwire** | A planted canary in an outbound payload is a hard deny, regardless of destination. |
| **Egress budget** | A session cannot stream data out indefinitely; the byte budget fails closed. |
| **Tamper-evident audit** | Every decision is appended to a hash-chained, HMAC-authenticated log before execution. Offline verification is a CLI command. |
| **Kill switch** | Kill one session or all sessions. Pending approvals are revoked; later calls fail closed. |
| **Monitor mode** | Policy can run in `monitor` to record would-be blocks while allowing execution during rollout. |

## Quick start

Requires **Node.js 20.11+**. There are **no runtime npm dependencies** — no
install step, no lockfile, no supply chain.

```bash
git clone <this-repo> sluice
cd sluice
node src/cli.js serve --demo
```

Open the dashboard URL printed on startup. The admin token is generated into
`data/admin-token.key` (or set `SLUICE_TOKEN`). The dashboard is served locally
with a strict CSP and requires a bearer token for every API call.

```bash
# Adversarial + benign suite: 21 attacks, 9 benign controls
node src/cli.js lab

# Verify the audit chain offline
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
      "args": ["/absolute/path/to/sluice/src/cli.js", "mcp",
               "--url", "http://127.0.0.1:8787"],
      "env": { "SLUICE_TOKEN": "<token from data/admin-token.key>" }
    }
  }
}
```

Tools appear namespaced as `files__read`, `mail__send`, and so on. Policy keys
use `server/tool`. The bridge holds one Sluice session and forwards JSON-RPC
unchanged.

## How a decision is made

Every `tools/call` runs the same ordered pipeline. It fails at the first
violation:

1. **Session** — exists, active, not expired/killed, call budget remaining.
2. **Lease** — tool named in the signed capability set.
3. **Registry** — tool was announced by a server; definition is not quarantined.
4. **Policy** — a rule exists; default effect is deny.
5. **Arguments** — schema/type/length validation, size cap.
6. **Paths** — canonicalization, traversal rejection, allowed roots.
7. **SQL** — single statement, allowlisted verb, no stacking/comment tricks.
8. **Egress** — destination present and on the allowlist; byte budget.
9. **Canary** — hard deny if present.
10. **Taint** — secret → deny; tainted → human approval (or deny when policy says so).
11. **Audit** — append the decision, then execute.
12. **Ingest** — result provenance is recorded for later calls.

The decision path is synchronous, deterministic and dependency-free. In the
benchmark it is **~0.18 ms p50 / 0.36 ms p95** per decision including audit write.

## Policy

Policies are plain JSON. The shipped default is in
[`policy/default.json`](policy/default.json):

```json
{
  "mode": "enforce",
  "defaultEffect": "deny",
  "session": { "ttlSeconds": 1800, "maxCalls": 300,
               "maxEgressBytes": 65536, "maxSourceBytes": 262144 },
  "sinks": { "requireApprovalForTaint": true, "blockCanary": true,
             "approvalTtlSeconds": 120 },
  "tools": {
    "files/read": {
      "class": "source", "trust": "trusted", "sensitivity": "private",
      "allowPaths": ["/workspace/**"]
    },
    "mail/send": {
      "class": "sink", "targetKind": "domain",
      "targetFields": ["to", "cc"],
      "allowDomains": ["corp.example"],
      "requiresApproval": "tainted"
    }
  }
}
```

Tool classes are `source`, `sink`, `mutator` and `internal`. Sources carry a
trust level (`trusted`/`untrusted`) and sensitivity (`public`/`internal`/
`private`/`secret`). Sinks declare how destinations are extracted and which are
allowed. `requiresApproval` is `never`, `tainted` or `always`.

Invalid policy fails at load: unknown classes, unsafe roots (`/`, `..`),
non-absolute paths, malformed domains and contradictory settings are rejected
rather than silently ignored.

## HTTP control plane

All `/api/*` routes require `Authorization: Bearer <token>` (except `/api/health`).
Host and Origin are validated to resist DNS rebinding and CSRF. Mutations require
`application/json`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Liveness, version, mode (public) |
| GET | `/api/state` | Tools, sessions, stats, policy summary |
| GET | `/api/events?limit=` | Audit events |
| GET | `/api/stream` | Server-sent events (live) |
| GET | `/api/pending` | Pending approvals (redacted previews) |
| POST | `/api/pending/:id/decision` | Approve/deny |
| GET | `/api/tools` | Tool registry and integrity state |
| POST | `/api/tools/:server/:tool/approve` | Re-pin a quarantined tool |
| GET/POST | `/api/sessions` | List / mint a session + lease |
| POST | `/api/sessions/:id/kill` | Revoke one session |
| POST | `/api/kill-all` | Revoke all sessions |
| GET | `/api/audit/verify` | Verify chain + MACs |
| GET | `/api/audit/export` | NDJSON export |
| POST | `/api/v1/execute` | Programmatic execution with a lease |
| POST | `/api/lab/run` | Run the adversarial suite |
| GET | `/api/lab/results` | Last lab result |
| POST | `/mcp` | Streamable-HTTP MCP endpoint |

## Measured results

From the final run on Node 22.22.2 / Linux x64 (see
[`docs/TEST-REPORT.md`](docs/TEST-REPORT.md)):

| Check | Result |
|---|---|
| Unit + integration tests | **73 / 73 pass** |
| Adversarial suite | **21 / 21 blocked** (0 bypassed) |
| Benign controls | **9 / 9 pass**, 0 false blocks |
| Lab decision latency | **p95 1.5–3.2 ms** across runs |
| Kernel decision benchmark | **p50 0.18 ms, p95 0.36 ms, p99 0.64 ms** (~4,500/s) |
| Taint ingest throughput | **~6.5 MB/s** on a 649 KB document |
| Audit chain | **verified** (hash chain + HMAC) |
| Deployment smoke | **11 / 11 pass** |

The lab is a **synthetic, deterministic suite built for this project**. It
demonstrates that the controls behave as designed against the listed attack
classes. It is not a third-party benchmark and does not prove resistance to
every prompt injection or every adaptive attacker. See
[`SECURITY.md`](SECURITY.md) for the threat model and honest limits.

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

## Documentation

- [`docs/RESEARCH.md`](docs/RESEARCH.md) — problem, current sources, prior art, design rationale
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — components, data flow, trust boundaries, algorithms
- [`SECURITY.md`](SECURITY.md) — threat model, controls, assessment, limitations, disclosure
- [`DEPLOYMENT.md`](DEPLOYMENT.md) — production deployment, TLS, systemd, Docker, operations
- [`docs/TEST-REPORT.md`](docs/TEST-REPORT.md) — commands, results, per-case evidence
- [`ROADMAP.md`](ROADMAP.md) — what is next and what is deliberately out of scope

## Honest scope

Sluice is a **gateway-level information-flow control** for tool calls. It is not
a model, not a sandbox for arbitrary code, and not a guarantee that an agent
will behave correctly. It trusts its own process and the operator. It detects
secrets by value and content shingles, so a paraphrase that shares no shingle
can evade it; aggregates are not tainted; image/audio/binary channels are out of
scope. MCP clients can time out while an approval is pending. These limits are
documented in detail in [`SECURITY.md`](SECURITY.md).

Defensive security only. Use it on systems you are authorized to protect.

## License

Apache-2.0.
