import fs from 'node:fs';
import { isPlainObject, canonicalPath, hostOf } from './util.js';

export const TOOL_CLASSES = new Set(['source', 'sink', 'mutator', 'internal']);
export const TRUST_LEVELS = new Set(['trusted', 'untrusted']);
export const SENSITIVITY = new Set(['public', 'internal', 'private', 'secret']);
const DEFAULT_SESSION = { ttlSeconds: 3600, maxCalls: 500, maxEgressBytes: 65536, maxSourceBytes: 262144 };
const DEFAULT_INTEGRITY = { autoPin: true, hideQuarantined: true, quarantineOnHighRisk: true };
const DEFAULT_SINKS = { requireApprovalForTaint: true, requireApprovalForUntrusted: true, blockCanary: true, approvalTtlSeconds: 120 };

export function normalizePolicy(raw) {
  if (!isPlainObject(raw)) throw new Error('policy must be a JSON object');
  if (!isPlainObject(raw.tools)) throw new Error('policy.tools must be an object');
  const policy = {
    version: raw.version ?? 1,
    mode: raw.mode === 'monitor' ? 'monitor' : 'enforce',
    defaultEffect: raw.defaultEffect === 'allow' ? 'allow' : 'deny',
    session: { ...DEFAULT_SESSION, ...(raw.session || {}) },
    integrity: { ...DEFAULT_INTEGRITY, ...(raw.integrity || {}) },
    sinks: { ...DEFAULT_SINKS, ...(raw.sinks || {}) },
    tools: {},
  };
  for (const [name, t] of Object.entries(raw.tools)) {
    if (!/^[a-zA-Z0-9_.*/-]+$/.test(name)) throw new Error(`invalid tool key: ${name}`);
    if (!isPlainObject(t)) throw new Error(`tool ${name} must be an object`);
    const cls = t.class ?? 'internal';
    if (!TOOL_CLASSES.has(cls)) throw new Error(`tool ${name}: invalid class ${cls}`);
    const trust = t.trust ?? 'trusted';
    if (!TRUST_LEVELS.has(trust)) throw new Error(`tool ${name}: invalid trust ${trust}`);
    const sensitivity = t.sensitivity ?? 'public';
    if (!SENSITIVITY.has(sensitivity)) throw new Error(`tool ${name}: invalid sensitivity ${sensitivity}`);
    const entry = {
      class: cls, trust, sensitivity,
      allowDomains: Array.isArray(t.allowDomains) ? t.allowDomains.map(String) : null,
      targetKind: t.targetKind ?? (t.allowDomains ? 'domain' : 'none'),
      targetFields: Array.isArray(t.targetFields) ? t.targetFields.map(String) : null,
      allowPaths: Array.isArray(t.allowPaths) ? t.allowPaths.map(String) : null,
      requiredArgs: Array.isArray(t.requiredArgs) ? t.requiredArgs.map(String) : null,
      sql: Boolean(t.sql),
      allowStatements: Array.isArray(t.allowStatements) ? t.allowStatements.map((s) => String(s).toUpperCase()) : null,
      requiresApproval: t.requiresApproval ?? (cls === 'sink' ? (t.dangerous ? 'always' : 'tainted') : 'never'),
      dangerous: Boolean(t.dangerous),
    };
    if (!['never', 'tainted', 'always', 'untrusted'].includes(entry.requiresApproval)) {
      throw new Error(`tool ${name}: requiresApproval must be never|tainted|untrusted|always`);
    }
    if (entry.targetKind !== 'domain' && entry.targetKind !== 'none') throw new Error(`tool ${name}: invalid targetKind`);
    if (entry.allowPaths) {
      for (const p of entry.allowPaths) {
        if (!p.startsWith('/') || p.includes('..') || p.includes('\0')) throw new Error(`tool ${name}: unsafe allowPaths entry ${p}`);
      }
    }
    policy.tools[name] = entry;
  }
  return policy;
}

export function loadPolicy(file) {
  return normalizePolicy(JSON.parse(fs.readFileSync(file, 'utf8')));
}

export function toolRule(policy, fullName) {
  if (policy.tools[fullName]) return { key: fullName, rule: policy.tools[fullName] };
  const [server, tool] = fullName.split('/');
  for (const key of [`${server}/*`, `*/${tool}`, '*/*']) {
    if (key && policy.tools[key]) return { key, rule: policy.tools[key] };
  }
  return null;
}

/** Prefix-glob path check. `/**` recursive, `/*` one level, exact otherwise. */
export function pathAllowed(candidate, patterns) {
  if (!patterns) return true;
  const c = canonicalPath(candidate);
  if (!c.ok) return false;
  return patterns.some((pat) => {
    if (pat.endsWith('/**')) {
      const base = pat.slice(0, -3) || '/';
      return c.path === base || c.path.startsWith(base === '/' ? '/' : base + '/');
    }
    if (pat.endsWith('/*')) {
      const base = pat.slice(0, -2) || '/';
      const prefix = base === '/' ? '/' : base + '/';
      return c.path.startsWith(prefix) && !c.path.slice(prefix.length).includes('/');
    }
    return c.path === pat;
  });
}

function getPath(obj, dotted) {
  let cur = obj;
  for (const part of dotted.split('.')) {
    if (cur == null) return undefined;
    if (Array.isArray(cur) && /^\d+$/.test(part)) cur = cur[Number(part)];
    else cur = cur[part];
  }
  return cur;
}

function typeOk(value, type) {
  if (type === 'string') return typeof value === 'string';
  if (type === 'number' || type === 'integer') return typeof value === 'number' && (type === 'number' || Number.isInteger(value));
  if (type === 'boolean') return typeof value === 'boolean';
  if (type === 'array') return Array.isArray(value);
  if (type === 'object') return isPlainObject(value);
  return true;
}

export function validateArgs(schema, args, requiredOverride) {
  const problems = [];
  if (!isPlainObject(args)) return ['arguments_must_be_object'];
  const req = requiredOverride ?? schema?.required ?? [];
  for (const key of req) if (args[key] === undefined) problems.push(`missing_required:${key}`);
  const props = schema?.properties || {};
  for (const [key, val] of Object.entries(args)) {
    const spec = props[key];
    if (!spec) continue;
    if (spec.type && !typeOk(val, spec.type)) problems.push(`wrong_type:${key}`);
    if (typeof val === 'string' && spec.maxLength && val.length > spec.maxLength) problems.push(`too_long:${key}`);
  }
  return [...new Set(problems)];
}

/** All external destinations a sink call would reach. */
export function egressTargets(rule, args, targetFields = null) {
  const targets = [];
  const walk = (v, path, depth) => {
    if (depth > 6) return;
    if (typeof v === 'string') {
      const u = hostOf(v);
      if (u) targets.push({ kind: 'url', host: u.host, field: path, value: v });
      else if (/^[^@\s]+@[^@\s]+$/.test(v)) {
        const host = v.split('@')[1].toLowerCase();
        if (host) targets.push({ kind: 'email', host, field: path, value: v });
      }
    } else if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${path}[${i}]`, depth + 1));
    else if (isPlainObject(v)) for (const [k, x] of Object.entries(v)) walk(x, path ? `${path}.${k}` : k, depth + 1);
  };
  if (targetFields) {
    for (const field of targetFields) {
      const v = getPath(args, field);
      if (v !== undefined) walk(v, field, 0);
    }
  } else {
    walk(args, '', 0);
  }
  if (rule?.targetKind === 'none') return { targets: [], requiredHost: null };
  return { targets, requiredHost: targets.length ? targets[0].host : null };
}

export function sqlViolation(rule, args) {
  if (!rule?.sql) return null;
  const text = ['query', 'statement', 'sql']
    .map((k) => args?.[k])
    .filter((v) => typeof v === 'string')
    .join(' ');
  if (!text) return 'sql_missing_statement';
  const body = text.trim();
  const first = (body.match(/^[a-zA-Z]+/) || [''])[0].toUpperCase();
  const allowed = rule.allowStatements ?? ['SELECT'];
  if (!allowed.includes(first)) return `sql_statement_not_allowed:${first || 'unknown'}`;
  const withoutTrailing = body.replace(/;\s*$/, '');
  if (withoutTrailing.includes(';')) return 'sql_multiple_statements';
  if (/--|\/\*|\*\//.test(body)) return 'sql_comment_sequence';
  return null;
}

export function validatePolicyFile(file) {
  try {
    const p = loadPolicy(file);
    return { ok: true, tools: Object.keys(p.tools).length, mode: p.mode };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}
