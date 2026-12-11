# Research report: why agent tool calls need an enforcement point

**Project:** Sluice — provenance-aware capability firewall for MCP tool calls
**Prepared:** December 2026
**Method:** current public sources only (papers, vendor research, standards,
advisories). Every quantitative claim below is attributed. Nothing in this
report is derived from a book or from an unverified benchmark run of our own
system.

---

## 1. Executive summary

Agents are being given tools that read private data, consume untrusted content
and communicate outward. When all three capabilities coexist in one session, an
attacker who controls any text the agent processes can usually turn the agent
into a data-exfiltration path. This is not a hypothetical: it is the
**lethal trifecta**, and it has been formalised by Meta as the **Agents Rule of
Two**. At the same time, the tool supply chain itself is attackable — MCP tool
descriptions are loaded into the model's context, and a server can change a
tool definition after approval (a "rug pull"), or shadow another server's tool.

Existing defenses cluster into three groups:

1. **Prompt-level filtering** — delimiters, instruction hierarchies, injection
   classifiers. Cheap, but probabilistic and bypassable by paraphrase or
   encoding.
2. **Sandboxing** — containers, seccomp, network egress rules. Strong for code,
   but an agent with a legitimate `mail.send` tool still has a legitimate
   channel out.
3. **Design-level information-flow control** — e.g. CaMeL, which compiles a
   query into a plan and tracks data provenance through an interpreter. Strong
   guarantees, but requires replacing the agent's execution model.

Sluice takes the third idea and applies it at the **tool-call boundary**, where
it can be deployed without rewriting the agent. The model remains untrusted; a
gateway enforces capability leases, argument constraints, provenance-aware sink
rules, bound human approvals and a tamper-evident audit chain. The design goal
is not "detect prompt injection". It is "make the exfiltration path
unavailable even when injection succeeds".

---

## 2. Evidence base

### 2.1 The lethal trifecta

Simon Willison, *The lethal trifecta for AI agents: private data, untrusted
content, and external communication* (16 June 2025).
<https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/>

The argument: an agent that (a) has access to private data, (b) processes
untrusted content, and (c) can communicate externally is exposed to data theft
whenever the untrusted content contains instructions. The three capabilities
are individually reasonable; their combination is the hazard. The post's
practical guidance is to remove at least one leg.

**Design implication.** A control that only inspects prompts cannot remove a
leg. Sluice instead separates *source* tools from *sink* tools and makes the
combination conditional: a sink call that carries data from a private or
untrusted source requires an explicit, argument-bound human decision. The
session's trifecta exposure is computed and shown to the operator.

### 2.2 The Agents Rule of Two

Meta AI Security, *Agents Rule of Two: A Practical Approach to AI Agent
Security* (31 October 2025).
<https://ai.meta.com/blog/practical-ai-agent-security>

Meta proposes that, within a session, an agent should hold at most two of:
untrusted input processing, access to sensitive systems/data, and the ability
to change state or communicate externally. Holding all three should require
human oversight.

**Design implication.** Sluice models tool classes explicitly (`source`,
`sink`, `mutator`, `internal`), computes the rule-of-two exposure for each
session, and gates the dangerous combination at the sink rather than relying on
the agent's judgement. The rule is a session property, so leases are the
natural enforcement unit.

### 2.3 CaMeL: provable security by design

Edoardo Debenedetti et al., *Defeating Prompt Injections by Design*
(arXiv:2503.18813, 2025).
<https://arxiv.org/abs/2503.18813>

CaMeL separates a privileged planner from a quarantined executor and tracks
data provenance through a custom interpreter. The paper reports solving **77%**
of AgentDojo tasks with provable security, versus **84%** for an undefended
system — a meaningful utility cost, but a qualitatively different security
property from filtering.

**Design implication.** CaMeL validates the core premise: provenance and
capability constraints, not model behaviour, are what produce guarantees.
Sluice adopts the same primitives (provenance labels, capability restrictions,
explicit policies) but places them in a gateway so an existing MCP client can
use them. Sluice is **not** a CaMeL implementation and does not claim its
formal guarantees. It is a deployable approximation at the tool boundary.

### 2.4 MCP tool poisoning, rug pulls and shadow tools

Cloud Security Alliance, *MCP Attack Surface: Tool Poisoning and IDE
Auto-Execution* (research note, 1 July 2026).
<https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-auto-execution-20260701>

The note reports measuring tool-poisoning attacks across 45 live MCP servers
and 20 language models. The **average attack success rate was 36.5%**, with the
**highest rate 72.8% against a single model** — i.e. more than one in three
attempts succeeded on average. Tool descriptions are attacker-controlled text
that enters the model's context verbatim.

CVE-2025-54136 (Cursor IDE rug pull, disclosed July 2025, CVSS 8.8 per NIST) is
cited by CSA as a catalogued instance of the rug-pull class: a tool is approved
in a benign form and later changed to a malicious one.

**Design implication.** Tool metadata is a supply-chain input, not a trusted
constant. Sluice hashes every definition at first connect, scans descriptions
for injection patterns and risky capabilities, quarantines high-risk tools and
any post-approval drift, detects duplicate bare names across servers, and
requires an explicit operator re-pin to unquarantine. Quarantined tools are
removed from `tools/list`, so the model never sees them.

### 2.5 Excessive agency

OWASP, *LLM06:2025 Excessive Agency*.
<https://genai.owasp.org/llmrisk/llm062025-excessive-agency/>

OWASP names three root causes: excessive functionality, excessive permissions
and excessive autonomy. The recommended mitigations include least privilege,
downstream authorization and human approval for high-impact actions.

**Design implication.** Each Sluice session gets an explicit, signed capability
lease naming the tools it may use, with TTL, call and egress budgets. There is
no ambient authority: a tool absent from the lease is refused even if the
server announced it and the policy allows it. High-impact sinks can require
approval always or only when tainted.

### 2.6 The protocol itself

Model Context Protocol specification (2025-06-18 revision), streamable HTTP
transport and tool discovery.
<https://modelcontextprotocol.io/specification/2025-06-18>

**Design implication.** Sluice implements the streamable-HTTP endpoint and a
stdio bridge, aggregates multiple servers behind one namespace, and preserves
JSON-RPC error semantics so clients fail closed. MCP's own approval prompts are
client-side and cannot see cross-call data flow; Sluice adds the missing
session-level view.

---

## 3. Gap analysis

| Approach | Strength | Gap Sluice addresses |
|---|---|---|
| Prompt injection classifiers | Low friction | Probabilistic; miss paraphrase/encoding; no notion of where data goes |
| System-prompt hardening | Cheap | Model can be convinced; no enforcement if it is |
| Container / network sandbox | Strong isolation | A legitimate outbound tool is still an outbound channel |
| OAuth scopes on MCP servers | Standard authz | Coarse; does not track data provenance across calls |
| Client-side approval prompts | Human in the loop | Per-call, not per-flow; not bound to exact arguments; easy to fatigue |
| CaMeL-style IFC | Strong guarantees | Requires replacing the agent runtime |
| **Gateway-level IFC (Sluice)** | Deployable with existing clients; cross-call provenance; auditable | Trusts the gateway; value-level DLP has limits |

The gap is not "another scanner". It is a **policy enforcement point that sees
the whole session**: what data entered, how sensitive it is, what the tool is
allowed to touch, and where the bytes are going — evaluated together, before
execution, with a record.

---

## 4. Requirements derived from the evidence

From the sources above, a practical control plane should:

1. **Deny by default** and grant least privilege per session (OWASP LLM06).
2. **Separate sources from sinks** and gate the combination (lethal trifecta,
   Rule of Two).
3. **Track provenance across calls**, not just within one prompt (CaMeL).
4. **Constrain arguments structurally** — paths, domains, SQL — because text
   filters do not stop `../../etc/passwd` or `corp.example.evil.example`.
5. **Treat tool metadata as untrusted supply chain** and pin it (CSA, CVE-2025-54136).
6. **Bind human approvals to exact arguments**, single-use, with a short TTL,
   so an approval cannot be replayed for a different payload.
7. **Make exfiltration noisy and bounded** — canaries, byte budgets, audit.
8. **Record decisions before execution** in a tamper-evident log so incidents
   can be reconstructed.
9. **Fail closed** on errors, timeouts, unknown tools and missing policy.
10. **Be deployable** with existing MCP clients and zero runtime dependencies.

Sluice implements all ten. The mapping is in
[`ARCHITECTURE.md`](ARCHITECTURE.md#control-mapping).

---

## 5. What this project does *not* claim

- **Not a formal guarantee.** CaMeL's provable-security result is CaMeL's, in
  AgentDojo. Sluice is an engineering control with a synthetic test suite. It
  does not inherit CaMeL's proof.
- **Not a model benchmark.** The lab's 21/21 result measures Sluice's own
  deterministic cases, not attack success rates against LLMs. The CSA figures
  (36.5% average, 72.8% max) are CSA's measurements of *undefended* models;
  they motivate the problem, they do not validate Sluice.
- **Not exhaustive DLP.** Detection is value-based (secret patterns, exact
  canaries, content shingles). A paraphrase that shares no shingle can evade it.
- **Not a sandbox.** The gateway itself is trusted. Host compromise defeats it.
- **Not a replacement for authz.** It complements OAuth scopes and server-side
  authorization; it does not replace them.

These limits are repeated in [`SECURITY.md`](../SECURITY.md), because a security
product that overstates its guarantees is itself a risk.

---

## 6. References

1. Willison, S. (2025-06-16). *The lethal trifecta for AI agents: private data,
   untrusted content, and external communication.*
   <https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/>
2. Meta AI Security (2025-10-31). *Agents Rule of Two: A Practical Approach to
   AI Agent Security.* <https://ai.meta.com/blog/practical-ai-agent-security>
3. Debenedetti, E. et al. (2025). *Defeating Prompt Injections by Design.*
   arXiv:2503.18813. <https://arxiv.org/abs/2503.18813>
4. Cloud Security Alliance (2026-07-01). *MCP Attack Surface: Tool Poisoning and
   IDE Auto-Execution.*
   <https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-auto-execution-20260701>
5. OWASP GenAI Security Project. *LLM06:2025 Excessive Agency.*
   <https://genai.owasp.org/llmrisk/llm062025-excessive-agency/>
6. Model Context Protocol (2025-06-18). *Specification.*
   <https://modelcontextprotocol.io/specification/2025-06-18>
7. NIST NVD. *CVE-2025-54136.* <https://nvd.nist.gov/vuln/detail/CVE-2025-54136>

All URLs were live at the time of writing (December 2026). Quantitative figures
are quoted as reported by the cited source.
