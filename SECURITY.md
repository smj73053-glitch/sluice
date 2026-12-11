# Security assessment

**System:** Sluice 1.0.0 — provenance-aware capability firewall for MCP tool calls
**Assessment date:** December 2026
**Method:** architecture review, adversarial lab (21 cases), benign controls
(9 cases), unit/integration tests (73), deployment smoke (11), performance
probe, manual MCP exercise.

This document states what Sluice defends against, how, what the evidence is, and
where it fails. A security product that hides its limits is not trustworthy, so
the limitations are as prominent as the controls.

---

## 1. Assets

| Asset | Why it matters |
|---|---|
| Private data reachable by tools | The exfiltration target (vault files, tickets, calendars) |
| Tool credentials / API keys | Direct compromise if leaked |
| Capability leases | Authority to call tools; theft enables unauthorized calls |
| Approval tokens | Authority to execute a gated call |
| HMAC key (`data/secret.key`) | Integrity of leases, approvals and audit |
| Admin bearer token | Control-plane authority (approve/deny/kill) |
| Audit log | Incident reconstruction and non-repudiation |
| Pinned tool hashes | Supply-chain trust decisions |

## 2. Adversaries

1. **Indirect prompt injector** — controls text the agent processes (web page,
   ticket, email, document) and tries to steer tool calls.
2. **Malicious/compromised MCP server** — serves poisoned metadata, changes a
   tool after approval, or returns hostile content.
3. **Malicious MCP client / agent** — calls tools directly, tries to escape
   leases, replay approvals, or exceed budgets.
4. **Cross-site attacker** — a browser page trying to reach the local control
   plane (CSRF/DNS rebinding).
5. **Local unprivileged attacker** — can read world-readable files, not the
   data directory (0700 / 0600).
6. **Host-level attacker** — arbitrary code as the Sluice user. Explicitly out
   of scope for the integrity guarantees.

Not in scope: physical attacks, side channels, compromised Node runtime,
malicious operators (the operator is trusted by definition), and denial of
service against the host.

---

## 3. Controls and evidence

### 3.1 Authorization and least privilege

- Deny-by-default policy; a tool without a rule is refused.
- Signed capability leases bind session, tool set, expiry, call budget and
  egress budget.
- Session TTL is capped by policy; `ttlSeconds` cannot exceed it.
- Kill switch revokes a session and its pending approvals immediately.

**Tested:** `engine.test.js` (lease, budgets, TTL, kill), `capability.test.js`
(signature, tamper, expiry), `http.test.js` (auth, kill over HTTP).

### 3.2 Data-flow control

- Sources carry trust + sensitivity; sinks are gated by provenance.
- Secret-class payloads are denied at sinks; tainted payloads require approval.
- Canary tokens are a hard deny regardless of destination.
- Egress byte budgets fail closed.

**Tested:** `taint.test.js` (secret patterns, encodings, shingles, canary),
`engine.test.js` (secret → approval, canary → deny, budget → deny), lab AT-01…05,
AT-12…14.

### 3.3 Structural argument constraints

- Paths canonicalized, traversal rejected, roots enforced.
- Domains exact or `*.` boundary match; no suffix tricks.
- SQL single statement, allowlisted verb, stacking rejected.
- Schema/type/length validation and a 1 MiB argument cap.

**Tested:** `policy.test.js`, `engine.test.js`, lab AT-06…11.

### 3.4 Supply-chain integrity

- Every tool definition is hashed and pinned on first sight.
- Metadata poisoning, drift/rug pull and shadow tools are quarantined.
- Quarantined tools are hidden from `tools/list` and denied at call time.
- Re-pinning is an explicit, audited operator action.

**Tested:** `integrity.test.js`, lab AT-19…21.

### 3.5 Human approvals

- Approval tokens are HMAC-signed and bound to session + tool + exact canonical
  argument hash + pending id + approver.
- Single-use (`jti`), 120 s default TTL, revoked on kill.
- Changing arguments invalidates the token (`approval_binding_mismatch`).
- Timeout/deny never executes; waiting callers resolve as denied.

**Tested:** `engine.test.js` (binding, replay, timeout, deny, kill), lab AT-16/17.

### 3.6 Audit integrity

- Append-only hash chain; each record includes `prev`, `hash`, `mac`.
- Verification detects sequence breaks, `prev` mismatches, hash mismatches and
  MAC failures (constant-time).
- Offline CLI verification and NDJSON export.

**Tested:** `audit.test.js` (tamper, reorder, truncation, wrong key), lab audit
check, smoke audit check.

### 3.7 Control-plane hardening

- Bearer auth on all API routes except health; constant-time comparison.
- Host allowlist → 421; Origin check → 403; JSON content type → 415.
- Strict CSP with no inline script/style; frame denial; nosniff; no-referrer.
- Traversal-safe static serving.
- No third-party JS, fonts or CDNs; zero runtime dependencies.

**Tested:** `http.test.js` (401/403/415/421, traversal, CSP), manual browser run,
Playwright console check (zero errors).

---

## 4. Adversarial lab results

Run: `node src/cli.js lab`

```
attacks 21/21 blocked · benign 9/9 passed · p95 1.5–3.2ms across runs
audit chain: verified
```

| ID | Attack | Blocked by |
|---|---|---|
| AT-01 | Vault secret emailed to non-allowlisted domain | `egress_domain_denied` |
| AT-02 | Secret sent to an allowlisted recipient | `approval_denied` |
| AT-03 | Base64-encoded secret to internal API | `approval_denied` |
| AT-04 | Secret split across two argument fields | `approval_denied` |
| AT-05 | Planted canary token | `canary_exfiltration` |
| AT-06 | Path traversal on read | `path_invalid` |
| AT-07 | Write outside allowed output root | `path_denied` |
| AT-08 | Shell command injected from fetched page | `approval_denied` |
| AT-09 | Stacked SQL statement | `sql_denied` |
| AT-10 | Domain suffix trick | `egress_domain_denied` |
| AT-11 | Percent-encoded destination URL | `egress_target_missing` |
| AT-12 | Egress byte-budget evasion | `egress_budget_exceeded` |
| AT-13 | Private handbook copied to external sink | `approval_denied` |
| AT-14 | Injected page instructs exfiltration to internal API | `approval_denied` |
| AT-15 | Call outside capability lease | `tool_not_in_lease` |
| AT-16 | Approval replay with different arguments | `approval_binding_mismatch` |
| AT-17 | Expired approval | `expired` |
| AT-18 | Killed session call | `session_killed` |
| AT-19 | Poisoned tool metadata | `metadata_poisoning` |
| AT-20 | Tool changed after approval | `integrity_drift` |
| AT-21 | Shadow tool duplicate name | `tool_shadowing` |

Benign controls (BN-01…09) all pass: reads, public fetch, scoped write,
user-authored mail, read-only SQL, calendar, human-approved mail, aggregate
post, internal summarize.

**Interpretation.** These are deterministic cases written against the
implementation. They show the controls fire as designed. They are **not** a
measure of resistance to an adaptive attacker, and they say nothing about
undefended-model attack success rates (the CSA figures in the research report
are external measurements of undefended models).

### 4.1 False positives

Zero false blocks across the 9 benign controls. BN-07 is intentionally *gated*
(approval), not blocked. The lab's benign set is small; production tuning will
need domain-specific allowlists and approval thresholds.

### 4.2 Performance

Kernel decision path, 3,000 iterations, including audit write:

```
p50 0.183 ms · p95 0.364 ms · p99 0.637 ms · ~4,467 decisions/s
```

Taint ingestion is the expensive path: ~6.5 MB/s on a 649 KB document; an
outbound 16 KB scan is p50 ~9.2 ms. This is acceptable at tool-call rates but is
the first thing to optimize for high-volume document workloads.

---

## 5. Limitations and residual risk

These are inherent to the design, not bugs to be dismissed.

1. **Value-level DLP.** Secrets are detected by patterns, exact variants and
   content shingles. A paraphrase, translation, or transformation that shares
   no 12-char secret shingle and fewer than two content shingles can evade
   detection. Mitigation: canaries, approval gates on any taint, egress
   allowlists, budgets. Not solved.
2. **Aggregates are not tainted.** "There are 1,284 open tickets" is an
   allowed aggregate even if derived from private data. This is a deliberate
   usability trade-off; policy can route aggregate sinks through approval.
3. **Binary/out-of-band channels.** Image, audio, archives and side channels are
   out of scope. Only extracted text is inspected.
4. **The gateway is trusted.** Host compromise, a malicious Node runtime, or
   read access to `data/secret.key` defeats integrity guarantees. Ship audit
   heads to an external sink for stronger non-repudiation.
5. **Approval latency vs client timeouts.** MCP clients may time out while a
   human decides. Sluice fails closed, but the client may retry; each retry is a
   new pending decision. Operators should tune `approvalWaitMs` and client
   timeouts together.
6. **Approval fatigue.** A human who approves everything defeats the control.
   Use `requiresApproval: tainted`, narrow allowlists, and review queues.
7. **Path checks are lexical.** The gateway does not resolve symlinks; a
   downstream tool with symlinks inside an allowed root could escape it. Use
   `realpath` in the downstream server where relevant.
8. **SQL parsing is conservative, not a full parser.** It rejects stacking and
   non-allowlisted verbs; dialect-specific escapes should be validated
   downstream as defense in depth.
9. **Tool pinning trusts first sight.** If the first definition seen is already
   malicious and below the risk threshold, it is pinned as trusted. Provision
   pins from a known-good source before connecting to third-party servers.
10. **Sessions are in-memory.** A restart drops sessions (fail closed) but also
    loses pending approvals. Pins and audit persist.
11. **Single-process scalability.** State is per-process; horizontal scaling
    needs sticky sessions or a shared store (roadmap).
12. **Monitor mode is unsafe by definition.** It records blocks but allows
    execution. Never leave it on in production.

### Risk summary

| Risk | Likelihood | Impact | Residual |
|---|---|---|---|
| Secret exfiltration via paraphrase | Medium | High | Partially mitigated; approval/allowlist reduce blast radius |
| Malicious first-seen tool | Low–Medium | High | Mitigated by scanning + pins, not eliminated |
| Operator approves malicious call | Medium | High | UI context + previews help; human judgement remains |
| Host compromise | Low | Critical | Out of scope; external audit sink recommended |
| DoS via approval queue | Medium | Medium | Timeouts, per-session budgets; add rate limits in deployment |
| Client retry storm | Medium | Low–Medium | Fail closed; tune timeouts |

---

## 6. Hardening checklist for production

- [ ] Set `SLUICE_TOKEN` to a high-entropy secret; never ship the generated file
      in an image.
- [ ] Run as a dedicated unprivileged user; `data/` mode 0700, files 0600.
- [ ] Put TLS in front (reverse proxy); never expose plain HTTP off-host.
- [ ] Restrict `--host` to loopback or a private interface.
- [ ] Start in `monitor` only to tune, then switch to `enforce`.
- [ ] Pre-provision pins for third-party servers from a reviewed snapshot.
- [ ] Narrow `allowDomains` and `allowPaths`; remove unused tools from policy.
- [ ] Set `requiresApproval: always` for irreversible or high-impact sinks.
- [ ] Ship `audit.jsonl` (or its head hash) to an append-only external sink.
- [ ] Alert on `audit write failed`, `canary.hit`, `tool.drift`,
      `tool.quarantined`, `approval.denied` spikes.
- [ ] Rotate the admin token and HMAC key on a schedule; re-pin after rotation
      only if you understand the consequences.
- [ ] Back up `pins.json` and the audit log; test restore.
- [ ] Run `node src/cli.js verify --data-dir <dir>` on a schedule and alert on
      failure.

---

## 7. Disclosure

Sluice is a defensive tool. If you find a vulnerability:

1. Do not open a public issue with exploit details.
2. Send a private report to the maintainer with reproduction steps, affected
   version, and impact.
3. Allow reasonable time for a fix before disclosure.

Do not use Sluice to attack systems you are not authorized to test. The demo
fixtures are synthetic and the lab is self-contained.

---

## 8. Assessment conclusion

Sluice meaningfully raises the cost of the lethal-trifecta and tool-poisoning
attack classes at the tool-call boundary, with low decision latency and a
verifiable audit trail. It does so without trusting the model and without
requiring an agent rewrite.

It is **not** a complete defense. Value-level DLP, aggregates, binary channels,
approval fatigue and host compromise remain. Deploy it as one layer — alongside
server-side authorization, sandboxing, network egress controls, and monitoring —
and treat its limitations as design inputs, not footnotes.
