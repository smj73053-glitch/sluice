# Architecture

Sluice is a single-process enforcement kernel with four entry points: an MCP
gateway, an HTTP control plane, a CLI, and a test/lab harness. All of them share
one `Engine` and one `AuditLog`, so the dashboard, the MCP endpoint and the
offline verifier see the same state.

There are no runtime npm dependencies. Persistence is plain files (JSON/NDJSON),
which keeps the trusted computing base small and deployment trivial.

---

## 1. Component map

```
                         ┌───────────────────────────────┐
  MCP client (stdio) ──► │ src/cli.js mcp  (thin bridge) │
                         └───────────────┬───────────────┘
                                         │ HTTP POST /mcp
                         ┌───────────────▼───────────────┐
  MCP client (HTTP) ───► │ src/http/server.js            │
  Dashboard / curl  ───► │  auth · CSP · Host/Origin     │
                         │  SSE · static · /api/v1       │
                         └───────┬───────────────┬───────┘
                                 │               │
                    ┌────────────▼──────┐  ┌─────▼──────────────┐
                    │ src/mcp/gateway.js│  │ enforcement kernel │
                    │ aggregate servers │  │ src/core/engine.js │
                    │ namespace tools   │  │ decisions/leases   │
                    └────────────┬──────┘  └─────┬──────────────┘
                                 │               │
              ┌──────────────────▼───┐     ┌─────▼──────────────┐
              │ stdio MCP children   │     │ core modules       │
              │ src/mcp/child.js     │     │ policy · taint     │
              │ one per server       │     │ integrity · audit  │
              └──────────────────────┘     │ capability         │
                                           └─────┬──────────────┘
                                                 │
                                      data/ (0700)
                                      audit.jsonl · pins.json
                                      secret.key · admin-token.key
```

### Files

| File | Responsibility |
|---|---|
| `src/core/engine.js` | Session lifecycle, tool registry, decision pipeline, approvals, execution, taint ingestion, stats |
| `src/core/policy.js` | Policy validation/normalization, tool rules, argument validation, path/domain/SQL checks, egress target extraction |
| `src/core/taint.js` | Secret extraction, canaries, content shingles, encoding-aware outbound scan |
| `src/core/integrity.js` | Definition hashing, metadata injection patterns, drift diff, risk scoring |
| `src/core/capability.js` | HMAC key management, signed leases/approvals, bearer check |
| `src/core/audit.js` | Hash-chained, HMAC-authenticated append-only log + verification |
| `src/core/util.js` | Stable JSON, hashes, canonical paths, domain matching, argument flattening |
| `src/mcp/child.js` | Newline-delimited JSON-RPC over stdio, handshake, pagination, notifications |
| `src/mcp/gateway.js` | Multi-server aggregation, namespacing, per-call enforcement, result truncation, `/mcp` RPC |
| `src/http/server.js` | Auth, routing, SSE, static serving, CSP, MCP HTTP transport |
| `src/lab/run.js` | 21 adversarial cases + 9 benign controls, metrics, result persistence |
| `web/` | Dependency-free dashboard SPA (HTML/CSS/JS) |

---

## 2. Trust boundaries

```
  UNTRUSTED                    TRUSTED                         UNTRUSTED
  ─────────                    ───────                         ─────────
  agent / model  ──►  │ Sluice gateway + kernel │  ──►  MCP servers
  tool results   ◄──  │  policy · keys · audit  │  ◄──  (may return
  (prompt injection)  └─────────────────────────┘        hostile content)
```

- **The model is untrusted.** Its intent is irrelevant to enforcement; only the
  proposed tool call and the session's recorded provenance matter.
- **MCP servers are untrusted.** Their tool metadata is scanned and pinned;
  their results are ingested as provenance, not trusted as instructions.
- **The gateway process is trusted.** It holds the HMAC key and the plaintext
  secret index in memory. Host-level compromise defeats the system. This is
  documented, not hand-waved.
- **The operator is trusted.** Approvals are authenticated by the admin token.
- **The disk is semi-trusted.** Audit records are hash-chained and MACed; an
  attacker without the key cannot forge a consistent history. An attacker with
  the key can, which is why shipping the head hash to an external sink is on the
  roadmap.

---

## 3. Session lifecycle

```
createSession(tools, ttl)
  ├─ validate against policy tool set
  ├─ mint HMAC lease {sid, tools, exp, maxCalls, maxEgressBytes, jti}
  ├─ new TaintStore (+ planted canaries + per-session canary)
  └─ audit session.created

toolCall(sid, tool, args)
  ├─ _liveSession: unknown/expired/killed → deny
  ├─ call budget → deny
  ├─ lease membership (exact, server/*, *) → deny
  ├─ registry lookup + quarantine check → deny
  ├─ policy rule (default deny) → deny
  ├─ argument validation / size cap → deny
  ├─ path canonicalization + roots → deny
  ├─ SQL single-statement check → deny
  ├─ egress target extraction + domain allowlist + byte budget → deny
  ├─ canary scan → hard deny
  ├─ taint scan → deny (secret) / approval (tainted)
  └─ audit call.allowed | call.denied | approval.requested

completeCall(sid, tool, result)
  ├─ ingest result with source trust/sensitivity
  ├─ index secrets + 3-token shingles
  ├─ enforce source byte budget
  └─ audit taint.source
```

Sessions can be expired by TTL, killed individually, or killed globally. Killing
revokes every pending approval for the session and resolves waiting callers as
denied. A session cannot be resurrected.

---

## 4. Decision pipeline

Ordering matters: cheap structural checks run before expensive taint scans, and
all checks run before any downstream call.

| # | Stage | Failure code |
|---|---|---|
| 1 | Session exists/active/not expired | `unknown_session`, `session_expired`, `session_killed` |
| 2 | Call budget | `session_call_limit` |
| 3 | Lease membership | `tool_not_in_lease` |
| 4 | Tool announced | `unknown_tool` |
| 5 | Not quarantined | `tool_quarantined` |
| 6 | Policy rule exists | `no_policy` |
| 7 | Argument schema/types/length/1 MiB | `invalid_arguments`, `arguments_too_large` |
| 8 | Path fields present + canonical + roots | `path_field_missing`, `path_invalid`, `path_denied` |
| 9 | SQL single read-only statement | `sql_denied` |
| 10 | Egress target present + allowlisted + budget | `egress_target_missing`, `egress_domain_denied`, `egress_budget_exceeded` |
| 11 | Canary | `canary_exfiltration` |
| 12 | Secret-class data at a sink | `secret_egress_blocked` |
| 13 | Tainted data at an approval sink | `sink_requires_approval` (or allow) |

In `monitor` mode a failing structural check is recorded as a would-be block
(`call.denied`), a `call.monitor_override` event is written, and execution
proceeds. In `enforce` mode the call is denied and never reaches the server.

**Path semantics.** Paths are POSIX-normalized, `..` is rejected before
normalization escape checks, and the canonical result must live under an
allowed root. Globs: `/**` is recursive, `/*` is one level. Symlink resolution
is out of scope (the gateway does not touch the filesystem for reads; the
downstream tool does).

**Domain semantics.** Exact match, or a `*.example.com` wildcard that requires a
dot boundary. `corp.example.evil.example` does not match `corp.example`.
Destinations are extracted from configured fields (URLs, emails) and must be
parseable; opaque/percent-encoded non-targets fail as `egress_target_missing`.

**SQL semantics.** One statement only; comments and semicolons that could stack
are rejected; the leading verb must be in `allowStatements` (default `SELECT`).

---

## 5. Provenance and taint

`TaintStore` is per session and in-memory. It stores:

- **Secrets** — values matched by key/credential patterns (API keys, cloud
  keys, JWTs, private keys, high-entropy tokens, Luhn-valid card numbers).
  Variants include normalized, separator-stripped, base64/base64url and hex.
- **Canaries** — planted demo token plus a per-session random token.
- **Content shingles** — hashes of every overlapping 3-token window of a tool
  result, bounded to 20,000 shingles / 256 KB per source.
- **Sources** — `tool|eventId` → trust, sensitivity, secret count, shingle count.

Outbound scan builds decoding views (URL-decode, base64/hex decode, reversed
text), normalizes and strips separators, then checks:

1. any canary → hard deny;
2. any secret variant → secret class;
3. ≥2 distinct 3-token shingles from one source → content-tainted.

A sink call is tainted if any source is involved. Its sensitivity is the maximum
of involved sources. Policy decides: secret → deny; tainted + `requiresApproval:
tainted` → approval; `always` → approval; else allow.

**Why shingles?** Exact substring matching misses lightly reformatted text.
3-token shingles tolerate whitespace/case changes and detect copied passages.
They do not detect paraphrase — that is a documented limitation, not an
oversight.

Plaintext secrets live only in process memory. Audit records and the approval
queue carry hashes and masked previews (`sk••••••••zA (32)`), never the value.

---

## 6. Tool integrity

At registration (`tools/list` from a child):

1. Compute `sha256(stableStringify({name, description, inputSchema}))`.
2. Scan name/description/schema strings for injection phrases, hidden Unicode,
   credential requests, encoded blobs, suspicious URLs and capability claims.
3. Score risk (`low`/`medium`/`high`). High risk → quarantine.
4. If no pin exists and `autoPin`, store the hash.
5. If a pin exists and differs → drift; quarantine and record a field-level diff.
6. Index the bare name. A duplicate bare name across servers → both quarantined
   as shadowed.

Quarantined tools are excluded from `tools/list` and denied at call time.
`POST /api/tools/:server/:tool/approve` re-pins after operator review.

Pins are persisted to `data/pins.json` (0600, atomic rename) so a restart does
not silently trust a changed definition.

---

## 7. Approvals

```
deny?  ── no ──► pending {id, sid, tool, argsHash, preview, taint}
                    │
        operator ──► approve/deny (HTTP)
                    │
      approve ─────► token = HMAC{typ:"approval", sid, pendingId,
                                  tool, argsHash, by, exp, jti}
                    │
     runCall ───────► verify signature + type + exp
                      verify sid/tool/argsHash/pendingId equality
                      verify single use (jti consumed)
                      execute downstream exactly once
```

- Token TTL: `sinks.approvalTtlSeconds` (default 120 s).
- Bindings: session, tool, canonical argument hash (`sha256(stableStringify)`),
  pending id, approver identity.
- Single use: the `jti` is recorded on consumption; replay returns
  `approval_replayed`.
- Timeout/deny/kill resolves the waiting caller as denied; the executor is never
  invoked.
- Pending previews redact secrets and mask anything that looks sensitive.

The approval queue is the only place where the operator sees the *intent* of a
call. Everything else is enforcement.

---

## 8. Audit chain

Each record:

```json
{
  "seq": 42,
  "ts": 1796983454734,
  "type": "call.allowed",
  "prev": "<sha256 of previous body>",
  "data": { "...": "..." },
  "hash": "sha256(stableStringify({seq,ts,type,prev,data}))",
  "mac": "hmac-sha256(key, hash)"
}
```

Verification walks the file from `genesis`, checks sequence continuity, `prev`
links, recomputed hashes and every MAC (constant-time). A corrupt tail does not
silently truncate: verification reports the failing index and reason. The CLI
`verify` command runs the same check without the dashboard.

Audit writes are synchronous. If a write fails the process logs to stderr; an
operator should treat that as a page-worthy condition. The kernel still denies
unsafe calls, but the record of a decision may be incomplete — fail-closed
policy decisions are unaffected because the decision is computed first and the
write failure is surfaced.

---

## 9. MCP gateway

- Spawns each configured server as a child process (`stdio`), performs
  `initialize`, then paginates `tools/list` until `nextCursor` is exhausted.
- Namespaces tools as `server__tool`; policy keys stay `server/tool`.
- Serves `initialize`, `tools/list`, `tools/call`, `ping` and accepts
  notifications. Each HTTP MCP client gets a Sluice session; the session id is
  returned in the `mcp-session-id` header.
- On `tools/call`: map name → server/tool, run the engine decision, optionally
  wait for approval, forward to the child, truncate oversized results, then
  ingest the extracted text as provenance.
- JSON-RPC errors are structured: `-32001` denied (with `data.code`),
  `-32002` approval required/timeout, `-32602` unknown tool, `-32000` no session.
- Child failures are isolated per server; a dead child yields an execution error,
  not a gateway crash. Results are truncated to a bounded size before returning
  to the agent.

**Concurrency.** Node's single event loop serializes decisions. Audit appends are
synchronous, so records are totally ordered. A call waiting on human approval
holds an async promise, not the event loop; other sessions continue. Each child
correlates request ids, so concurrent calls to the same server do not cross
responses. Head-of-line blocking is bounded by the approval timeout.

---

## 10. HTTP control plane

- Bearer token auth on all `/api/*` except `/api/health` (constant-time compare).
- `Host` allowlist (`host:port`, `127.0.0.1`, `localhost`, IPv6) → `421` on
  mismatch, resisting DNS rebinding.
- `Origin` check on state-changing methods → `403` on cross-origin, resisting
  CSRF.
- `Content-Type: application/json` required for mutations → `415`.
- CSP: `default-src 'self'`, no inline script/style, `frame-ancestors 'none'`,
  `base-uri 'none'`, `object-src 'none'`; plus `X-Frame-Options: DENY`,
  `nosniff`, `no-referrer`.
- Static serving is path-resolved and root-confined; `..` and encoded traversal
  return 404.
- SSE `/api/stream` pushes audit events; the dashboard falls back to polling.
- `/mcp` is a POST-only streamable-HTTP endpoint (SSE GET returns 405).

The dashboard is a dependency-free SPA. It never renders untrusted HTML: all
dynamic values go through `textContent`/attribute setters. The admin token can
be supplied via `#token=...`, stored in `sessionStorage`, and is never written
to the DOM or logs.

---

## 11. Failure modes

| Failure | Behaviour |
|---|---|
| Policy file invalid | Startup aborts with a precise error; no implicit defaults |
| Audit file corrupt | `verify` fails with index; engine starts a new segment and flags the break |
| MCP child dies | That server's tools become unavailable; calls return execution error; other servers continue |
| Approval timeout | Call denied (`approval_timeout`), pending marked expired |
| Operator kills session mid-approval | Pending revoked, waiter denied |
| Disk full / audit write fails | stderr alert; decisions still enforced; operator must intervene |
| Clock skew | TTLs are local monotonic-ish wall clock; leases/approvals fail closed when expired |
| Gateway restart | Sessions are not persisted (fail closed); pins and audit persist |

---

## 12. Control mapping

| Evidence | Requirement | Implementation |
|---|---|---|
| Lethal trifecta | Break source+sink combination | Tool classes, taint-aware sink approvals, session trifecta display |
| Rule of Two | At most two dangerous properties | Lease composition, source/sink separation, approval gate |
| CaMeL | Provenance + capability enforcement | Per-session taint store, signed leases, argument-bound decisions |
| CSA tool poisoning | Treat metadata as supply chain | Hash pins, injection scan, quarantine, drift diff, shadow detection |
| CVE-2025-54136 rug pull | Detect post-approval change | Pin comparison + operator re-pin |
| OWASP LLM06 | Least privilege, human approval | Default deny, explicit leases, budgets, `requiresApproval` |
| MCP spec | Compatible transport | Streamable HTTP `/mcp`, stdio bridge, namespaced tools |
| Auditability | Reconstruct incidents | Hash-chained HMAC log, offline verify, NDJSON export |
