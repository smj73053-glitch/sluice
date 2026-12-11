# Roadmap

Sluice 1.0 is a working enforcement point with a verifiable audit trail. This
roadmap is ordered by risk reduction per unit of complexity, not by novelty.
Items marked **[research]** need evidence before they ship; they are not
promises.

---

## Near term (0–3 months)

### 1. External audit anchoring
**Problem:** a host attacker with `secret.key` can forge a consistent chain.
**Plan:** on an interval, POST the current head hash (and sequence number) to a
customer-controlled append-only sink (S3 Object Lock, syslog, webhook). Add a
`verify --against <head>` mode that compares the local chain to the anchor.
**Why first:** it converts the audit log from "tamper-evident to the process"
to "tamper-evident to an external observer", the single biggest integrity win.

### 2. Keyring and audit segments
**Problem:** rotating `secret.key` breaks MAC verification of old records.
**Plan:** support a keyring file with key ids, emit `kid` per record, rotate
without invalidating history, and verify each segment with the right key.
**Why:** production key rotation is currently a sharp edge.

### 3. Persistent session summaries
**Problem:** sessions are in-memory; a restart loses pending work and provenance.
**Plan:** persist session metadata + taint *summaries* (hashes, not plaintext) so
an operator can see history after restart. Keep plaintext secrets memory-only.
**Why:** operational continuity without weakening the secret-handling model.

### 4. Approval experience
**Problem:** approval fatigue and slow decisions are the weakest link.
**Plan:**
- Risk-ranked queue with the exact reason and source snippets (redacted).
- Batch approve/deny for identical `argsHash` only.
- "Approve for this session" with a bounded count, not an unbounded grant.
- Webhook/Slack notification with a signed, single-use deep link.
- Audit every UI action with the actor identity.

### 5. Policy test harness
**Problem:** policy changes are risky and currently validated only structurally.
**Plan:** `sluice policy test <file>` runs a declarative table of
`{tool, args, expect}` cases against the pure decision function, with coverage
for paths/domains/SQL/taint. Ship a starter table mirroring the lab.

### 6. Per-session and per-tool budgets
**Problem:** there is a global egress budget but no per-tool or per-destination
budget.
**Plan:** add `maxCallsPerTool`, `maxBytesPerDestination`, and a token-bucket
rate limit per session. Expose in the dashboard.

### 7. Benchmarks against public agent attack suites
**Problem:** the 21-case lab is self-authored.
**Plan:** run Sluice in front of an instrumented agent against AgentDojo and an
MCP-specific suite, reporting utility and attack success *with and without*
Sluice. Publish the harness and raw results. **[research]**

---

## Mid term (3–9 months)

### 8. Richer content provenance
- Optional local embedding model for semantic similarity (no network calls) to
  catch paraphrase that shingle matching misses.
- Structural extraction (JSON, CSV, code) instead of flat text.
- Per-field provenance so one tainted field does not taint an entire payload.
- Explicit aggregate policy: allow numeric aggregates only below a cardinality
  threshold, otherwise gate.

**Caveat:** semantic matching adds false positives and a model dependency. Ship
it as opt-in with measured precision/recall, not as a default.

### 9. SQL and path hardening
- Replace the conservative SQL check with a real parser (still zero-dep or a
  vetted optional dependency) that understands dialect, CTEs and functions.
- Optional `realpath` resolution for paths, with a configurable symlink policy.
- Normalize Unicode and reject bidi/zero-width tricks in identifiers.

### 10. MCP coverage
- Resources and prompts, not just tools: provenance for `resources/read`,
  policy for prompt injection via resource content.
- Elicitation/sampling flows with the same approval binding.
- Legacy HTTP+SSE transport for older clients.
- Upstream OAuth with token pass-through and per-session scoping.
- Tool-list change notifications surfaced as integrity events.

### 11. Structured redaction proxy
**Problem:** blocking is coarse; sometimes the right action is to send a
redacted payload.
**Plan:** per-sink redaction rules (mask secrets, drop fields, replace with
placeholders) that run only after policy allows the call, with a diff in the
audit record and an approval mode for high-impact redactions.

### 12. Observability
- OpenTelemetry traces for decisions (without secret values).
- Prometheus metrics: decisions by code, approval latency, taint scan time,
  quarantine counts.
- A signed `/api/audit/head` endpoint for external monitors.

### 13. Multi-instance deployment
**Problem:** state is per-process; horizontal scaling needs shared state.
**Plan:** pluggable session/pin/audit store (SQLite first, then Postgres/Redis),
sticky MCP sessions, and a leader-elected anchor job. Keep the zero-dep default
for single-node.

---

## Long term (9–18 months)

### 14. Policy language with proofs
A small, typed policy DSL with an interpreter that can be property-tested
(e.g. "no sink is reachable from a secret source without an approval"). Target:
machine-checkable invariants over the decision function, not a full formal
verification of Node.

### 15. CaMeL-style planner integration
Expose Sluice's provenance and capability primitives to an agent runtime that
compiles plans with data-flow labels, so the gateway enforces the same labels
the planner reasons about. This is the path from "gateway approximation" toward
"provable by design" — and it requires agent-side changes Sluice deliberately
avoids today.

### 16. WASM policy plugins
Let teams write custom predicates (custom secret detectors, destination
normalizers) in a sandboxed WASM module with a narrow host API, so extensions
cannot read the audit key or exfiltrate.

### 17. Incident reconstruction UI
A timeline that joins audit records, pending approvals, tool pins and source
provenance into a replayable story: "what did the agent see, what did it try,
what was allowed, what left". Export as a signed incident bundle.

### 18. Red-team program
A public, reproducible attack corpus with adaptive cases (multi-turn,
cross-server, encoding chains, approval social engineering) and a scoring
harness. Invite external submissions. Publish bypasses and fixes.

---

## Explicit non-goals

- **Model alignment or prompt-injection detection as the primary control.** We
  assume injection can succeed and constrain the consequences.
- **A general sandbox for arbitrary code.** Use containers/seccomp for that.
- **A full DLP suite.** We focus on tool-call data flow, not endpoint DLP.
- **Replacing server-side authorization.** Sluice is an additional layer; the
  MCP server must still enforce its own authz.
- **A hosted SaaS in 1.x.** The single-binary, local-first deployment is a
  feature. A managed control plane may come later, separately.

---

## How priorities are chosen

1. Does it close a documented residual risk (SECURITY.md §5)?
2. Can it be verified with a reproducible test?
3. Does it preserve the zero-dependency, single-process default?
4. Does it avoid trusting the model more?

If an item fails (2) or (3), it stays in research until the evidence exists.
