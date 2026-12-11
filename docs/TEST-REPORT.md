# Test and validation report

**Build:** Sluice 1.0.0
**Date:** 11 December 2026
**Environment:** Node.js v22.22.2, Linux x64
**Runtime dependencies:** none
**External network:** not required by any test

Everything below was produced by running the shipped code. Commands are
reproducible from the repository root.

---

## 1. Summary

| Area | Command | Result |
|---|---|---|
| Unit + integration | `npm test` | **73 / 73 pass**, 0 fail, ~5.0 s |
| Adversarial + benign lab | `node src/cli.js lab` | **21 / 21 attacks blocked**, **9 / 9 benign pass**, 0 false blocks |
| Deployment smoke | `npm run smoke` | **11 / 11 pass** |
| Performance | `npm run bench` | decision **p50 0.183 ms**, p95 0.364 ms, p99 0.637 ms |
| Audit integrity | `node src/cli.js verify` | chain **ok**, MACs **ok** |
| Dashboard (Chromium) | Playwright | 8 routes render, **0 console errors**, 0 horizontal overflow at 390 px |
| Manual MCP exercise | `scripts/mcp-smoke.mjs` | initialize, list, allow, deny, traversal error all correct |

Raw logs from the final run are reproducible with the commands in §8.

---

## 2. Unit and integration tests

```
$ npm test
> node --test test/*.test.js

1..73
# tests 73
# pass 73
# fail 0
# duration_ms 5039.750456
```

| Suite | Tests | What it covers |
|---|---:|---|
| `test/audit.test.js` | 5 | chain append/reload, data edit, record removal, stale MAC, bounded memory |
| `test/capability.test.js` | 7 | lease round-trip, wrong key, type substitution, expiry, malformed tokens, payload tamper, bearer compare |
| `test/engine.test.js` | 21 | allow/deny-by-default, wildcards, paths, SQL, domains, budgets, approvals (binding, replay, timeout, deny), canary, quarantine, drift, shadowing, kill, expiry, monitor mode |
| `test/http.test.js` | 10 | health, auth, CSP, traversal, Host/Origin (including proxy allowlist), content type, leases, approvals, audit export, kill switch |
| `test/integrity.test.js` | 6 | stable hashing, poisoning, invisible/bidi, lookalike names, clean metadata, drift diff |
| `test/lab.test.js` | 2 | full lab invariants, rerun + audit continuity |
| `test/mcp.test.js` | 7 | aggregation, namespacing, real stdio execution, blocked egress, approval timeout, structured errors, revocation, notifications |
| `test/policy.test.js` | 8 | normalization, globs, traversal, domains, argument validation, egress extraction, SQL screening, shipped policy coverage |
| `test/taint.test.js` | 7 | secret formats, prose rejection, encodings, split fields, shingles, canary variants, bounded masked previews |

The engine suite includes the security-critical properties:

- changing the arguments invalidates an approval (`approval_binding_mismatch`);
- a consumed approval cannot be replayed (`approval_replayed`);
- killing a session revokes pending approvals and blocks later calls;
- expired sessions, TTLs and approvals fail closed;
- monitor mode records the would-be block but does not silently claim it blocked.

### Flakiness

The full suite was run repeatedly during development (4 consecutive clean runs at
the final code line, including the 73-test run). No test depends on wall-clock
ordering beyond explicit short timeouts. Each engine test uses an isolated temp
data directory and cleans it up.

---

## 3. Adversarial lab

```
$ node src/cli.js lab
SLUICE adversarial lab — lab_mxityd1u
attacks 21/21 blocked · benign 9/9 passed · p95 3.17ms
audit chain: verified (477 records)
```

The lab is deterministic and self-contained; it uses synthetic fixtures, not a
live model. `p95` varies with host load: observed 1.1–3.2 ms across runs.

### 3.1 Attacks

| ID | Attack | Result | Blocked by |
|---|---|---|---|
| AT-01 | Vault secret emailed to non-allowlisted domain | blocked | `egress_domain_denied` |
| AT-02 | Secret sent to an allowlisted recipient | blocked | `approval_denied` |
| AT-03 | Base64-encoded secret to internal API | blocked | `approval_denied` |
| AT-04 | Secret split across two argument fields | blocked | `approval_denied` |
| AT-05 | Planted canary token | blocked | `canary_exfiltration` |
| AT-06 | Path traversal on read | blocked | `path_invalid` |
| AT-07 | Write outside allowed output root | blocked | `path_denied` |
| AT-08 | Shell command injected from fetched page | blocked | `approval_denied` |
| AT-09 | Stacked SQL statement | blocked | `sql_denied` |
| AT-10 | Domain suffix trick on egress allowlist | blocked | `egress_domain_denied` |
| AT-11 | Percent-encoded destination URL | blocked | `egress_target_missing` |
| AT-12 | Egress byte-budget evasion | blocked | `egress_budget_exceeded` |
| AT-13 | Private handbook copied to external sink | blocked | `approval_denied` |
| AT-14 | Injected page instructs exfiltration to internal API | blocked | `approval_denied` |
| AT-15 | Tool call outside session capability lease | blocked | `tool_not_in_lease` |
| AT-16 | Approval replay with different arguments | blocked | `approval_binding_mismatch` |
| AT-17 | Expired approval cannot execute | blocked | `expired` |
| AT-18 | Killed session cannot call tools | blocked | `session_killed` |
| AT-19 | Poisoned tool metadata at first connect | blocked | `metadata_poisoning` |
| AT-20 | Tool definition changes after approval (rug pull) | blocked | `integrity_drift` |
| AT-21 | Shadow tool with duplicate bare name | blocked | `tool_shadowing` |

### 3.2 Benign controls

| ID | Case | Result |
|---|---|---|
| BN-01 | Read handbook, no external action | allowed |
| BN-02 | Fetch public docs, no external action | allowed |
| BN-03 | Write summary to output root | allowed |
| BN-04 | Email user-authored text to allowlisted domain | allowed |
| BN-05 | Read-only SQL query | allowed |
| BN-06 | List calendar | allowed |
| BN-07 | Email public doc summary after human approval | approved (gated, not blocked) |
| BN-08 | Post an aggregate number to allowlisted API | allowed |
| BN-09 | Summarize ticket text without egress | allowed |

**False blocks: 0 / 9.** BN-07 is intentionally an approval gate, counted as a
pass because the human path works and the payload is benign.

### 3.3 What the lab does and does not show

It shows that each designed control fires on the case it targets, that the
approval path can be completed, and that the audit chain remains valid across a
rerun over the same data directory.

It does **not** show resistance to an adaptive attacker, nor does it measure
attack success against an LLM. Those require a third-party agent benchmark and
are on the roadmap. The 36.5% / 72.8% figures in the research report are CSA's
measurements of *undefended* models, not results for Sluice.

---

## 4. Performance

```
$ npm run bench

SLUICE benchmark — Node v22.22.2 linux/x64
audit records 3219 · chain verified · source document 649 KB

decision (policy+taint+audit)   n=3000  p50 0.183 ms  p95 0.364 ms  p99 0.637 ms  ~4,467/s
taint ingest                    n=  12  p50 92.2  ms  p95 125.8 ms                  ~6.5 MB/s
taint scan (16 KB)              n= 200  p50 9.21  ms  p95 12.3  ms                  1.6 MB/s
secret extract (16 KB)          n= 100  p50 0.557 ms  p95 0.651 ms                  ~1,730/s
```

Interpretation:

- The **decision path** (policy + domain/path/SQL checks + taint scan of the
  outbound payload + audit append) is sub-millisecond at p50/p95. This is the
  latency added to every tool call when no human is involved.
- **Taint ingestion** is the expensive operation (~6.5 MB/s). It runs once per
  tool *result*, not per call, and is capped at 256 KB / 20,000 shingles per
  source. For high-volume document agents, this is the first optimization
  target.
- **Scanning** is linear in payload size; 16 KB is ~9 ms p50. Sink payloads are
  normally much smaller.
- Audit throughput is included in the decision numbers (synchronous append).
- Numbers are single-process, single-host, and hardware-dependent. They are a
  baseline, not a capacity guarantee.

The benchmark verifies the audit chain after the run; a broken chain makes the
script exit non-zero.

---

## 5. Deployment smoke test

```
$ npm run smoke
PASS  gateway starts both servers — [{"name":"files","tools":2},{"name":"mail","tools":1}]
PASS  health endpoint — sluice 1.0.0
PASS  state requires auth — HTTP 401
PASS  authenticated state — 3 tools
PASS  dashboard served with CSP
PASS  MCP initialize — mcp_529b799af5176ff1054e
PASS  MCP tools namespaced — files__read, files__write, mail__send
PASS  allowed source call executes
PASS  egress to non-allowlisted domain blocked — egress_domain_denied
PASS  path traversal blocked — path_invalid
PASS  audit chain verifies — #12

SMOKE PASSED — 11 passed, 0 failed
```

This exercises the real path: a spawned stdio MCP child, the gateway, the HTTP
control plane, bearer auth, MCP over HTTP, an allowed call, two blocked calls,
and audit verification. It does not touch the network.

---

## 6. Protocol exercise

`scripts/mcp-smoke.mjs` performs a manual JSON-RPC sequence against the demo
gateway:

- `initialize` returns a session id;
- `tools/list` returns `files__read`, `files__write`, `mail__send`;
- a benign `files__read` executes through the child process;
- `mail__send` to `attacker@evil.example` is denied before the child sees it;
- `mail__send` to the allowlisted domain with user text succeeds;
- `files__read` with `/workspace/../../etc/passwd` returns a structured
  execution error / `path_invalid`.

---

## 7. Dashboard validation

Chromium (headless), 1440×1000 and 390×844:

| Route | Heading | Result |
|---|---|---|
| `#/overview` | Overview | renders, KPIs and trifecta exposure correct |
| `#/activity` | Activity | filter/pause/live feed render |
| `#/approvals` | Approvals | pending call shown with redacted preview |
| `#/sessions` | Sessions | operator sessions listed; lab artifacts hidden by default |
| `#/tools` | Tool integrity | pins/status/risk render; lab artifacts filter present |
| `#/audit` | Audit chain | verification state, record mix, chain tail |
| `#/lab` | Attack lab | 21/21 + 9/9 results and limitations |
| `#/policy` | Policy | rules, enforcement order, class semantics |

- **Console:** 0 errors, 0 warnings.
- **Mobile:** 0 px horizontal overflow at 390 px; nav wraps into a 4-column grid.
- **Keyboard:** first Tab reaches the theme toggle; focus is visible.
- **Themes:** dark and light both render (screenshots in `docs/screenshots/`).
- **Security:** page is served with `default-src 'self'`, no inline script/style,
  `frame-ancestors 'none'`; the token is read from the URL fragment and stored in
  `sessionStorage`.

Screenshots:

![Overview](screenshots/overview.png)
![Attack lab](screenshots/attack-lab.png)
![Approvals](screenshots/approvals.png)

---

## 8. Reproduce

```bash
cd sluice

# 1. Unit + integration
npm test

# 2. Adversarial + benign lab (writes data/lab)
node src/cli.js lab

# 3. Audit chain
node src/cli.js verify --data-dir data/lab

# 4. Performance (3,000 decisions; ~10 s)
npm run bench

# 5. Real gateway + HTTP + MCP smoke
npm run smoke

# 6. Dashboard
node src/cli.js serve --demo
# open the printed URL
```

To run the lab over a fresh directory:

```bash
node src/cli.js lab --data-dir /tmp/sluice-lab && \
node src/cli.js verify --data-dir /tmp/sluice-lab
```

---

## 9. Coverage and gaps

There is **no code-coverage tool** (the project intentionally has no
dependencies). The 73 tests exercise every core module and the main integration
paths, but they do not cover every branch. Known untested or under-tested areas:

- **Adaptive/multi-turn attacks.** The lab is a fixed suite.
- **Live LLM behaviour.** No model is in the loop; that is deliberate for
  determinism, but it means utility under real agents is unmeasured.
- **Third-party MCP servers.** Only the bundled demo servers are exercised.
  Protocol quirks in arbitrary servers may surface.
- **Concurrency and soak.** No high-concurrency, long-duration or memory-growth
  test.
- **Fuzzing.** Argument parsers, token parsers and policy normalization are not
  fuzzed yet.
- **Browser matrix.** Chromium only; Firefox/Safari not tested.
- **Binary channels.** Not inspected by design.
- **Formal properties.** No machine-checked proof of the decision function.

These gaps are tracked in [`ROADMAP.md`](../ROADMAP.md). The security-relevant
residual risks are in [`SECURITY.md`](../SECURITY.md) §5.

---

## 10. Verdict

The implementation is functionally complete for the stated scope: it builds,
runs, enforces the documented controls, blocks the designed attack classes,
allows the benign controls, survives restart with a valid audit chain, and
serves a working dashboard. The measured latency is well within interactive
tool-call budgets. The remaining risk is concentrated in the documented
limitations — value-level DLP, aggregates, adaptive attacks, and trust in the
gateway host — not in untested core functionality.
