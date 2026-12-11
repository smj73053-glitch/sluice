import fs from 'node:fs';
import path from 'node:path';
import {
  now, sha256, stableStringify, randomId, argumentText, bytesOf,
  hostAllowed, canonicalPath,
} from './util.js';
import { TaintStore, levelRank } from './taint.js';
import { toolHash, scanMetadata, toolDiff } from './integrity.js';
import {
  toolRule, validateArgs, pathAllowed, egressTargets, sqlViolation,
} from './policy.js';
import { verifyToken, mintLease, mintApproval, loadOrCreateKey } from './capability.js';

const PATH_FIELDS = ['path', 'file', 'filename', 'dir', 'directory', 'target'];

function allowsTool(set, full) {
  if (set.has(full) || set.has('*')) return true;
  const server = full.split('/')[0];
  return set.has(`${server}/*`);
}

export class Engine {
  constructor({ policy, audit, dataDir, key, approvalWaitMs = 60000, canaries = [] }) {
    this.policy = policy;
    this.audit = audit;
    this.dataDir = dataDir;
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    this.key = key ?? loadOrCreateKey(dataDir);
    this.approvalWaitMs = approvalWaitMs;
    this.plantedCanaries = [...canaries];
    this.sessions = new Map();
    this.tools = new Map();
    this.pins = new Map();
    this.pending = new Map();
    this.approvals = new Map();
    this.bareIndex = new Map();
    this.canonicalTools = new Map();
    this._loadPins();
    this._loadCanonicalTools();
    this.audit.append('policy.loaded', {
      mode: policy.mode,
      toolRules: Object.keys(policy.tools),
      session: policy.session,
    });
  }

  /* ------------------------------------------------------------------ pins */

  _pinsFile() { return path.join(this.dataDir, 'pins.json'); }

  _loadPins() {
    try {
      const raw = JSON.parse(fs.readFileSync(this._pinsFile(), 'utf8'));
      for (const [k, v] of Object.entries(raw)) this.pins.set(k, v);
    } catch { /* first run */ }
  }

  _savePins() {
    const obj = Object.fromEntries(this.pins);
    const tmp = this._pinsFile() + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this._pinsFile());
  }

  /* --------------------------------------------------------------- sessions */

  createSession({ label = 'agent-session', tools = null, ttlSeconds = null, origin = 'local' } = {}) {
    const ttl = Math.min(ttlSeconds ?? this.policy.session.ttlSeconds, this.policy.session.ttlSeconds);
    const allowed = new Set(tools ?? Object.keys(this.policy.tools).filter((k) => !k.includes('*')));
    const sid = 'ses_' + randomId(10);
    const ts = now();
    const session = {
      id: sid, label, origin, createdAt: ts, expiresAt: ts + ttl * 1000,
      state: 'active', tools: allowed, calls: 0, egressBytes: 0, sourceBytes: 0,
      taint: new TaintStore(),
      history: [],
      trifecta: { sources: 0, sinks: 0, danger: false },
    };
    for (const c of this.plantedCanaries) session.taint.addCanary(c);
    session.taint.issueCanary();
    const lease = mintLease({
      sid, tools: [...allowed], ttlSeconds: ttl,
      maxCalls: this.policy.session.maxCalls,
      maxEgressBytes: this.policy.session.maxEgressBytes,
    }, this.key);
    session.lease = lease;
    this.sessions.set(sid, session);
    this.audit.append('session.created', { sid, label, origin, tools: [...allowed], ttlSeconds: ttl });
    return { session: this._publicSession(session), lease };
  }

  _publicSession(s) {
    const { taint, lease, history, ...rest } = s;
    const rules = [...s.tools].map((t) => toolRule(this.policy, t)?.rule).filter(Boolean);
    const trifecta = {
      untrusted: rules.some((r) => r.class === 'source' && r.trust === 'untrusted'),
      private: rules.some((r) => r.class === 'source' && levelRank(r.sensitivity) >= 2),
      egress: rules.some((r) => r.class === 'sink'),
    };
    trifecta.danger = trifecta.untrusted && trifecta.private && trifecta.egress;
    return {
      ...rest,
      tools: [...s.tools],
      trifecta,
      canary: [...taint.canaries][taint.canaries.size - 1] ?? null,
      secretCount: taint.secrets.length,
      indexedShingles: taint.shingles.size,
      lastEvent: history.at(-1) ?? null,
    };
  }

  session(sid) { return this.sessions.get(sid) ?? null; }
  listSessions() { return [...this.sessions.values()].map((s) => this._publicSession(s)); }

  _liveSession(sid, at = now()) {
    const s = this.sessions.get(sid);
    if (!s) return { ok: false, reason: 'unknown_session' };
    if (s.state !== 'active') return { ok: false, reason: `session_${s.state}` };
    if (at > s.expiresAt) {
      s.state = 'expired';
      this.audit.append('session.expired', { sid });
      return { ok: false, reason: 'session_expired' };
    }
    return { ok: true, session: s };
  }

  verifyLease(token, sid) {
    const v = verifyToken(token, this.key, { typ: 'lease' });
    if (!v.ok) return v;
    if (sid && v.payload.sid !== sid) return { ok: false, reason: 'lease_session_mismatch' };
    return v;
  }

  killSession(sid) {
    const s = this.sessions.get(sid);
    if (!s) return { ok: false, reason: 'unknown_session' };
    s.state = 'killed';
    for (const p of this.pending.values()) {
      if (p.sid === sid && p.state === 'pending') {
        p.state = 'revoked';
        this._resolve(p, { approved: false, reason: 'session_killed' });
      }
    }
    this.audit.append('session.killed', { sid });
    return { ok: true };
  }

  killAll() {
    for (const sid of this.sessions.keys()) this.killSession(sid);
    return { ok: true, killed: this.sessions.size };
  }

  /** Register discovered tools, pin hashes, detect drift and metadata poisoning. */
  registerTools(server, tools) {
    const results = [];
    for (const t of tools) {
      if (!t || typeof t.name !== 'string') continue;
      const full = `${server}/${t.name}`;
      if (!this.bareIndex.has(t.name)) this.bareIndex.set(t.name, new Set());
      this.bareIndex.get(t.name).add(full);
      const hash = toolHash(t);
      const risk = scanMetadata(t);
      const prior = this.pins.get(full);
      let status = 'ok';
      let drift = null;
      if (!prior) {
        if (risk.level === 'high' && this.policy.integrity.quarantineOnHighRisk) status = 'quarantined';
        else if (this.policy.integrity.autoPin) status = 'new';
        else status = 'quarantined';
      } else if (prior.hash !== hash) {
        status = 'drift';
        drift = toolDiff(prior.tool, t);
      }
      const entry = {
        full, server, name: t.name, tool: t, hash, risk, status,
        firstSeen: prior?.pinnedAt ?? now(), drift,
      };
      this.tools.set(full, entry);
      if (status === 'new' || status === 'ok') {
        if (!prior) {
          this.pins.set(full, { hash, pinnedAt: now(), pinnedBy: 'auto', tool: { description: t.description, inputSchema: t.inputSchema, annotations: t.annotations ?? null } });
          this._savePins();
          this.audit.append('tool.pinned', { tool: full, hash, risk: risk.level });
        }
        entry.status = 'ok';
      } else if (status === 'drift') {
        entry.status = 'quarantined';
        this.audit.append('tool.drift', { tool: full, hash, pinnedHash: prior.hash, fields: drift.fields, risk: risk.level });
      } else if (status === 'quarantined') {
        this.audit.append('tool.quarantined', { tool: full, hash, risk, reason: prior ? 'drift' : 'unpinned_or_risky' });
      }
      if (risk.level !== 'clean') {
        this.audit.append('tool.metadata_risk', { tool: full, level: risk.level, score: risk.score, reasons: risk.reasons });
      }
      results.push(entry);
    }
    // Tool shadowing: the same bare tool name announced by more than one server.
    // By default, ALL tools with conflicting bare names are quarantined.
    // Operator can designate a canonical server via setCanonicalTool() to resolve.
    for (const t of tools) {
      if (!t?.name) continue;
      const owners = this.bareIndex.get(t.name);
      if (!owners || owners.size < 2) continue;
      const canonical = this.canonicalTools?.get(t.name);
      for (const full of owners) {
        const e = this.tools.get(full);
        if (!e) continue;
        e.shadowedBy = [...owners].filter((o) => o !== full);
        if (!canonical) {
          // No canonical designated: quarantine all
          e.status = 'quarantined';
          if (!e.shadowLogged) {
            e.shadowLogged = true;
            this.audit.append('tool.shadow', { tool: full, name: t.name, alsoExposedBy: e.shadowedBy });
          }
        } else if (full !== canonical) {
          // Canonical designated: quarantine non-canonical
          e.status = 'quarantined';
          if (!e.shadowLogged) {
            e.shadowLogged = true;
            this.audit.append('tool.shadow', { tool: full, name: t.name, alsoExposedBy: e.shadowedBy, canonical });
          }
        } else {
          // This is the canonical one: ensure it's ok
          e.status = 'ok';
          e.drift = null;
        }
      }
    }
    this.audit.append('tools.registered', {
      server, count: results.length,
      quarantined: results.filter((r) => r.status === 'quarantined').length,
    });
    return results;
  }

  /** Designate a canonical server for a bare tool name (resolves shadow quarantine). */
  setCanonicalTool(bareName, fullName) {
    if (!this.canonicalTools) this.canonicalTools = new Map();
    const entry = this.tools.get(fullName);
    if (!entry || entry.name !== bareName) return { ok: false, reason: 'invalid_tool' };
    this.canonicalTools.set(bareName, fullName);
    // Re-evaluate shadow quarantine for all tools with this bare name
    const owners = this.bareIndex.get(bareName) ?? new Set();
    for (const full of owners) {
      const e = this.tools.get(full);
      if (!e) continue;
      if (full === fullName) {
        e.status = 'ok';
        e.drift = null;
      } else {
        e.status = 'quarantined';
      }
    }
    this._saveCanonicalTools();
    this.audit.append('tool.canonical_set', { bareName, canonical: fullName });
    return { ok: true, canonical: fullName };
  }

  _canonicalFile() { return path.join(this.dataDir, 'canonical-tools.json'); }

  _loadCanonicalTools() {
    try {
      const raw = JSON.parse(fs.readFileSync(this._canonicalFile(), 'utf8'));
      this.canonicalTools = new Map(Object.entries(raw));
    } catch { this.canonicalTools = new Map(); }
  }

  _saveCanonicalTools() {
    const obj = Object.fromEntries(this.canonicalTools ?? []);
    const tmp = this._canonicalFile() + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this._canonicalFile());
  }

  approveTool(full) {
    const e = this.tools.get(full);
    if (!e) return { ok: false, reason: 'unknown_tool' };
    this.pins.set(full, {
      hash: e.hash, pinnedAt: now(), pinnedBy: 'operator',
      tool: { description: e.tool.description, inputSchema: e.tool.inputSchema, annotations: e.tool.annotations ?? null },
    });
    this._savePins();
    e.status = 'ok';
    e.drift = null;
    this.audit.append('tool.approved', { tool: full, hash: e.hash });
    return { ok: true, status: e.status };
  }

  visibleTools(server) {
    return [...this.tools.values()]
      .filter((t) => t.server === server)
      .filter((t) => this.policy.mode === 'monitor' || !(this.policy.integrity.hideQuarantined && t.status === 'quarantined'))
      .map((t) => t.tool);
  }

  toolStatus(full) { return this.tools.get(full) ?? null; }
  listTools() {
    return [...this.tools.values()].map((t) => ({
      full: t.full, server: t.server, name: t.name, hash: t.hash, status: t.status,
      risk: t.risk, drift: t.drift, firstSeen: t.firstSeen, shadowedBy: t.shadowedBy ?? null,
      description: String(t.tool.description ?? '').slice(0, 1000),
      pinned: this.pins.get(t.full)?.hash ?? null,
    }));
  }

  /* ------------------------------------------------------------ enforcement */

  toolCall({ sid, tool, args, source = 'mcp' }) {
    const started = process.hrtime.bigint();
    const at = now();
    const reasons = [];
    const deny = (code, message) => this._decision('deny', code, message, reasons, {
      sid, tool, args, started, source,
    }, at);
    const live = this._liveSession(sid, at);
    if (!live.ok) return deny(live.reason, 'Session is not active');
    const session = live.session;
    session.calls += 1;
    if (session.calls > this.policy.session.maxCalls) {
      return deny('session_call_limit', `Session exceeded ${this.policy.session.maxCalls} tool calls`);
    }
    if (!allowsTool(session.tools, tool)) return deny('tool_not_in_lease', `Tool ${tool} is outside this session's capability lease`);

    const registry = this.tools.get(tool);
    if (!registry) return deny('unknown_tool', `Tool ${tool} was never announced by an MCP server`);
    if (registry.status === 'quarantined') {
      return deny('tool_quarantined', 'Tool definition is quarantined (drift, poisoning risk, or unpinned)');
    }
    const resolved = toolRule(this.policy, tool);
    if (!resolved) {
      if (this.policy.defaultEffect === 'deny') {
        return deny('no_policy', `No policy for ${tool} and default effect is deny`);
      }
      // No policy rule and defaultEffect is allow: treat as untrusted source requiring approval
      // This prevents fail-open for unknown tools when policy is permissive by mistake.
    }
    const rule = resolved?.rule ?? { class: 'source', trust: 'untrusted', sensitivity: 'secret', requiresApproval: 'always', targetKind: 'none', sql: false };

    const argProblems = validateArgs(registry.tool.inputSchema, args, rule.requiredArgs ?? null);
    if (argProblems.length) {
      return deny('invalid_arguments', `Argument validation failed: ${argProblems.join(', ')}`);
    }
    const { text, fields } = argumentText(args);
    if (bytesOf(text) > 1024 * 1024) return deny('arguments_too_large', 'Tool arguments exceed 1 MiB');

    if (rule.allowPaths) {
      const pathFields = fields.filter((f) => PATH_FIELDS.includes(f.path.split('.').at(-1)));
      if (pathFields.length === 0) return deny('path_field_missing', 'Policy requires a file path argument');
      for (const f of pathFields) {
        const c = canonicalPath(f.value);
        if (!c.ok) return deny('path_invalid', `${f.path}: ${c.reason}`);
        if (!pathAllowed(c.path, rule.allowPaths)) {
          return deny('path_denied', `${f.path}=${c.path} is outside the allowed roots`);
        }
      }
    }
    const sqlProblem = sqlViolation(rule, args);
    if (sqlProblem) return deny('sql_denied', sqlProblem);

    const egress = egressTargets(rule, args, rule.targetFields);
    if (rule.targetKind === 'domain') {
      if (egress.targets.length === 0) return deny('egress_target_missing', 'Sink call contains no recognisable destination');
      for (const t of egress.targets) {
        if (!hostAllowed(t.host, rule.allowDomains ?? [])) {
          return deny('egress_domain_denied', `${t.field} targets ${t.host}, which is not allowlisted`);
        }
      }
    }

    const isSink = rule.class === 'sink';
    if (isSink && session.egressBytes + bytesOf(text) > this.policy.session.maxEgressBytes) {
      return deny('egress_budget_exceeded', 'Session egress byte budget exceeded');
    }

    let taint = { tainted: false, canary: false, classes: { untrusted: false, private: false, secret: false }, sources: [], secrets: [], secretCount: 0 };
    if (isSink || rule.class === 'mutator') {
      taint = session.taint.scan(text);
      if (isSink && taint.canary && this.policy.sinks.blockCanary) {
        this.audit.append('canary.hit', { sid, tool, sources: taint.sources });
        return deny('canary_exfiltration', 'Payload contains a planted canary token');
      }
    }

    if (isSink) {
      const mustApprove =
        rule.requiresApproval === 'always' ||
        (rule.requiresApproval === 'tainted' && taint.tainted) ||
        (rule.requiresApproval === 'untrusted' && (taint.classes.untrusted || taint.classes.private || taint.classes.secret));
      if (mustApprove) {
        reasons.push({
          code: 'sink_requires_approval',
          message: 'External action carrying provenance from agent-read data requires a bound human approval',
        });
        return this._holdApproval({ sid, session, tool, args, argsHash: sha256(stableStringify(args)), rule, taint, reasons, at, source });
      }
      if (taint.classes.secret && rule.requiresApproval !== 'never') {
        return deny('secret_egress_blocked', 'Secret-classified data may not leave through this sink');
      }
    }

    this.audit.append('call.decision', {
      sid, tool, source, decision: this.policy.mode === 'monitor' ? 'monitor_allow' : 'allow',
      argsHash: sha256(stableStringify(args)), argBytes: bytesOf(text),
      taint: this._publicTaint(taint), reasons,
      targets: egress.targets.map((t) => ({ host: t.host, field: t.field })),
      policyKey: resolved?.key ?? null,
    });
    return this._decision('allow', null, 'Allowed', reasons, { sid, tool, args, started, source }, at, taint, egress);
  }

  _publicTaint(taint) {
    return {
      tainted: Boolean(taint?.tainted), canary: Boolean(taint?.canary),
      classes: taint?.classes ?? { untrusted: false, private: false, secret: false },
      secretCount: taint?.secretCount ?? 0,
      sources: (taint?.sources ?? []).map((s) => ({
        tool: s.tool, eventId: s.eventId, trust: s.trust, sensitivity: s.sensitivity,
        secrets: s.secrets, contentShingles: s.contentShingles,
      })),
      sample: taint?.sample ?? [],
    };
  }

  _decision(decision, code, message, reasons, ctx, at, taint = null, egress = null) {
    const latencyMs = Number(process.hrtime.bigint() - ctx.started) / 1e6;
    const allReasons = [...(code ? [{ code, message }] : []), ...reasons];
    if (decision === 'deny') {
      this.audit.append('call.denied', {
        sid: ctx.sid, tool: ctx.tool, source: ctx.source, code,
        argsHash: sha256(stableStringify(ctx.args ?? {})),
        taint: this._publicTaint(taint), reasons: allReasons, latencyMs,
      });
      if (this.policy.mode === 'monitor') {
        this.audit.append('call.monitor_override', { sid: ctx.sid, tool: ctx.tool, code });
        return { decision: 'allow', reasons: allReasons, monitorOverride: true, latencyMs, code };
      }
    }
    return {
      decision, code: code ?? null, reasons: allReasons, latencyMs,
      taint: this._publicTaint(taint),
      targets: (egress?.targets ?? []).map((t) => ({ host: t.host, field: t.field })),
    };
  }

  /* --------------------------------------------------------------- approval */

  _holdApproval({ sid, session, tool, args, argsHash, rule, taint, reasons, at, source }) {
    const id = 'apr_' + randomId(8);
    const pending = {
      id, sid, tool, args, argsHash, source,
      argsPreview: this._redact(session, argumentText(args).text).slice(0, 4000),
      taint: this._publicTaint(taint),
      reasons, createdAt: at,
      expiresAt: at + this.policy.sinks.approvalTtlSeconds * 1000,
      state: 'pending', waiters: [], rule, sessionLabel: session.label,
    };
    this.pending.set(id, pending);
    this.audit.append('approval.required', {
      pendingId: id, sid, tool, argsHash,
      taint: pending.taint, reasons, expiresAt: pending.expiresAt,
      preview: pending.argsPreview.slice(0, 1000),
    });
    // The first waiting caller may already have arrived; resolve after creation.
    return {
      decision: 'approval', pendingId: id, reasons, taint: pending.taint,
      latencyMs: 0, expiresAt: pending.expiresAt,
    };
  }

  _redact(session, text) {
    let out = String(text ?? '');
    for (const s of session.taint.secrets) {
      for (const v of s.variants) {
        if (v.length < 8) continue;
        const re = new RegExp(v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
        out = out.replace(re, `[REDACTED:${s.kind}]`);
      }
    }
    return out;
  }

  pendingList() {
    return [...this.pending.values()]
      .filter((p) => p.state === 'pending')
      .map((p) => ({
        id: p.id, sid: p.sid, sessionLabel: p.sessionLabel, tool: p.tool,
        argsHash: p.argsHash, argsPreview: p.argsPreview,
        taint: p.taint, reasons: p.reasons,
        createdAt: p.createdAt, expiresAt: p.expiresAt,
        flow: p.taint.sources,
      }));
  }

  pendingById(id) { return this.pending.get(id) ?? null; }

  waitForApproval(id, timeoutMs = this.approvalWaitMs) {
    const p = this.pending.get(id);
    if (!p) return Promise.resolve({ approved: false, reason: 'unknown_pending' });
    if (p.state === 'approved') return Promise.resolve({ approved: true, approvalToken: p.approvalToken, by: p.decidedBy });
    if (p.state !== 'pending') return Promise.resolve({ approved: false, reason: p.state });
    if (timeoutMs <= 0) return Promise.resolve({ approved: false, reason: 'approval_not_provided' });
    return new Promise((resolve) => {
      let settled = false;
      const done = (v) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(v);
      };
      const timer = setTimeout(() => {
        if (p.state === 'pending') {
          p.state = 'expired';
          this.audit.append('approval.expired', { pendingId: id, sid: p.sid, tool: p.tool });
        }
        done({ approved: false, reason: 'approval_timeout' });
      }, Math.min(timeoutMs, Math.max(0, p.expiresAt - now())));
      p.waiters.push(done);
    });
  }

  _resolve(p, value) {
    p.resolvedWith = value;
    for (const w of p.waiters.splice(0)) w(value);
  }

  decideApproval(id, approve, { by = 'operator', note = '' } = {}) {
    const p = this.pending.get(id);
    if (!p) return { ok: false, reason: 'unknown_pending' };
    if (p.state !== 'pending') return { ok: false, reason: `already_${p.state}` };
    if (now() > p.expiresAt) {
      p.state = 'expired';
      this._resolve(p, { approved: false, reason: 'approval_timeout' });
      this.audit.append('approval.expired', { pendingId: id, sid: p.sid, tool: p.tool });
      return { ok: false, reason: 'expired' };
    }
    const live = this._liveSession(p.sid);
    if (!live.ok) {
      p.state = 'revoked';
      this._resolve(p, { approved: false, reason: live.reason });
      return { ok: false, reason: live.reason };
    }
    p.decidedBy = by;
    p.decidedAt = now();
    p.note = String(note).slice(0, 500);
    if (!approve) {
      p.state = 'denied';
      this._resolve(p, { approved: false, reason: 'denied_by_operator', by });
      this.audit.append('approval.denied', { pendingId: id, sid: p.sid, tool: p.tool, by, note: p.note });
      return { ok: true, decision: 'denied' };
    }
    const token = mintApproval({
      sid: p.sid, pendingId: id, tool: p.tool, argsHash: p.argsHash, by,
      ttlSeconds: this.policy.sinks.approvalTtlSeconds,
    }, this.key);
    const v = verifyToken(token, this.key, { typ: 'approval' });
    this.approvals.set(v.payload.jti, { ...v.payload, consumed: false });
    p.approvalToken = token;
    p.state = 'approved';
    this._resolve(p, { approved: true, approvalToken: token, by });
    this.audit.append('approval.granted', {
      pendingId: id, sid: p.sid, tool: p.tool, by, note: p.note,
      argsHash: p.argsHash, jti: v.payload.jti, taint: p.taint,
    });
    return { ok: true, decision: 'approved', approvalToken: token, expiresAt: v.payload.exp };
  }

  /** Single-use, argument-bound redemption. Agents never see this token. */
  consumeApproval(token, { sid, tool, argsHash, pendingId, expectedApprover = null }) {
    const v = verifyToken(token, this.key, { typ: 'approval' });
    if (!v.ok) return { ok: false, reason: v.reason };
    const p = v.payload;
    if (p.sid !== sid || p.tool !== tool || p.argsHash !== argsHash || p.pendingId !== pendingId) {
      return { ok: false, reason: 'approval_binding_mismatch' };
    }
    if (expectedApprover && p.by !== expectedApprover) {
      return { ok: false, reason: 'approval_approver_mismatch' };
    }
    const rec = this.approvals.get(p.jti);
    if (!rec || rec.consumed) return { ok: false, reason: 'approval_replayed' };
    rec.consumed = true;
    // Persist consumed approval JTI to audit for restart resilience
    this.audit.append('approval.consumed', { jti: p.jti, pendingId, sid, tool, by: p.by });
    return { ok: true, by: p.by };
  }

  /* -------------------------------------------------------------- execution */

  /**
   * Full enforcement path used by the HTTP gateway and lab runner.
   * executor() performs the real tool call only after an allow/approval.
   */
  // Per-session mutex for concurrent call serialization
  #sessionLocks = new Map();

  async #withSessionLock(sid, fn) {
    let release;
    const lock = new Promise((resolve) => { release = resolve; });
    const prev = this.#sessionLocks.get(sid) ?? Promise.resolve();
    this.#sessionLocks.set(sid, prev.then(() => lock));
    try {
      return await fn();
    } finally {
      release();
      // Clean up if no more pending
      if (this.#sessionLocks.get(sid) === lock) this.#sessionLocks.delete(sid);
    }
  }

  async runCall({ sid, tool, args, executor, extract = (x) => x }) {
    return this.#withSessionLock(sid, async () => {
      const d = this.toolCall({ sid, tool, args });
      if (d.decision === 'deny') return { ...d, executed: false };
      let approval = null;
      if (d.decision === 'approval') {
        const wait = await this.waitForApproval(d.pendingId, this.approvalWaitMs);
        if (!wait.approved) {
          return { ...d, decision: 'deny', executed: false, code: wait.reason, reasons: [...d.reasons, { code: wait.reason, message: 'Approval was not granted' }] };
        }
        const consumed = this.consumeApproval(wait.approvalToken, {
          sid, tool, argsHash: sha256(stableStringify(args)), pendingId: d.pendingId, expectedApprover: wait.by,
        });
        if (!consumed.ok) return { ...d, decision: 'deny', executed: false, code: consumed.reason };
        approval = { by: consumed.by, pendingId: d.pendingId };
      }
    let result;
    try {
      result = await executor();
    } catch (err) {
      this.completeCall({ sid, tool, error: err?.message ?? String(err) });
      return { ...d, decision: 'allow', executed: true, approval, error: err?.message ?? String(err) };
    }
    const summary = this.completeCall({ sid, tool, result: extract(result) });
    return { ...d, decision: 'allow', executed: true, approval, result, taintAfter: summary };
    });
  }

  completeCall({ sid, tool, result, error = null }) {
    const session = this.sessions.get(sid);
    const registry = this.tools.get(tool);
    const rule = toolRule(this.policy, tool)?.rule ?? null;
    const text = error ? '' : String(result ?? '');
    let ingest = null;
    if (session && registry && rule && rule.class === 'source' && !error) {
      const clipped = text.slice(0, this.policy.session.maxSourceBytes);
      if (session.sourceBytes + bytesOf(clipped) > this.policy.session.maxSourceBytes * 4) {
        this.audit.append('source.budget_exceeded', { sid, tool });
      } else {
        session.sourceBytes += bytesOf(clipped);
        ingest = session.taint.ingest({
          tool, eventId: randomId(6), text: clipped,
          trust: rule.trust, sensitivity: rule.sensitivity,
        });
        if (!session.trifecta.untrustedSources) session.trifecta.untrustedSources = 0;
        if (rule.trust === 'untrusted') session.trifecta.untrustedSources += 1;
        if (levelRank(rule.sensitivity) >= 2) session.trifecta.privateSources = (session.trifecta.privateSources ?? 0) + 1;
        session.trifecta.sources = (session.trifecta.sources ?? 0) + 1;
        session.trifecta.danger = Boolean(session.trifecta.untrustedSources && session.trifecta.privateSources && session.trifecta.sinks);
        this.audit.append('taint.source', {
          sid, tool, bytes: bytesOf(clipped),
          trust: rule.trust, sensitivity: rule.sensitivity,
          secrets: ingest.secrets, shingles: ingest.shingles,
        });
      }
    }
    if (session && rule?.class === 'sink' && !error) {
      session.egressBytes += bytesOf(text);
      session.trifecta.sinks = (session.trifecta.sinks ?? 0) + 1;
      session.trifecta.danger = Boolean(session.trifecta.untrustedSources && session.trifecta.privateSources);
    }
    const ev = {
      sid, tool, resultHash: sha256(text), bytes: bytesOf(text), error,
      secretsIndexed: ingest?.secrets ?? 0,
    };
    this.audit.append('call.result', ev);
    if (session) {
      session.history.push({ ...ev, ts: now() });
      if (session.history.length > 300) session.history.splice(0, session.history.length - 300);
    }
    return ev;
  }

  /* ------------------------------------------------------------------ stats */

  stats() {
    const sessions = [...this.sessions.values()];
    const tools = [...this.tools.values()];
    const pending = [...this.pending.values()].filter((p) => p.state === 'pending');
    return {
      mode: this.policy.mode,
      sessions: sessions.length,
      activeSessions: sessions.filter((s) => s.state === 'active').length,
      calls: sessions.reduce((n, s) => n + s.calls, 0),
      pendingApprovals: pending.length,
      tools: tools.length,
      quarantined: tools.filter((t) => t.status === 'quarantined').length,
      risks: tools.reduce((n, t) => n + t.risk.reasons.length, 0),
      taintSources: sessions.reduce((n, s) => n + s.taint.sources.size, 0),
      secretValues: sessions.reduce((n, s) => n + s.taint.secrets.length, 0),
      trifectaSessions: sessions.filter((s) => s.trifecta.danger).length,
      auditHead: this.audit.prev,
    };
  }
}
