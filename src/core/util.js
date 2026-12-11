import crypto from 'node:crypto';

export const now = () => Date.now();

/** Deterministic JSON for hashing. Handles cycles and all JSON types. */
export function stableStringify(value) {
  const seen = new WeakSet();
  const walk = (v) => {
    if (v === null || v === undefined) return 'null';
    const t = typeof v;
    if (t === 'number') return Number.isFinite(v) ? JSON.stringify(v) : 'null';
    if (t === 'boolean' || t === 'string') return JSON.stringify(v);
    if (t === 'bigint') return JSON.stringify(v.toString());
    if (t !== 'object') return 'null';
    if (seen.has(v)) return '"[circular]"';
    seen.add(v);
    if (Array.isArray(v)) return '[' + v.map(walk).join(',') + ']';
    const keys = Object.keys(v).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + walk(v[k])).join(',') + '}';
  };
  return walk(value);
}

export const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
export const sha256Buf = (b) => crypto.createHash('sha256').update(b).digest();
export const hmac = (key, s) => crypto.createHmac('sha256', key).update(s).digest('hex');

export function b64url(buf) {
  return Buffer.from(buf).toString('base64url');
}
export function unb64url(s) {
  return Buffer.from(s, 'base64url');
}
export function randomId(bytes = 16) {
  return crypto.randomBytes(bytes).toString('hex');
}
export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}
export function timingSafeStr(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}
export const clamp = (n, lo, hi) => Math.max(lo, Math.min(hi, n));
export const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

export function maskSecret(value) {
  const s = String(value);
  if (s.length <= 6) return '•'.repeat(s.length);
  return s.slice(0, 2) + '•'.repeat(Math.min(12, s.length - 4)) + s.slice(-2) + ` (${s.length})`;
}

/** Normalised, case-folded, whitespace-collapsed text used for taint matching. */
export function normalizeText(s) {
  return String(s).normalize('NFKC').toLowerCase().replace(/\s+/g, ' ').trim();
}
export function stripSeparators(s) {
  return normalizeText(s).replace(/[^a-z0-9]/g, '');
}
export function tokenize(s) {
  return normalizeText(s).match(/[a-z0-9][a-z0-9._@/-]{2,}/g) || [];
}

/** Fast, non-cryptographic 64-bit-ish fingerprint for shingle sets (two FNV-1a 32s). */
export function fingerprint(s) {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ c, 0x85ebca6b) >>> 0;
    h2 ^= h2 >>> 13;
  }
  return h1.toString(36) + '.' + h2.toString(36);
}

/** Decode base64-looking runs so encoded exfiltration still matches. */
export function decodedViews(text) {
  const views = [String(text)];
  const re = /[A-Za-z0-9+/_-]{16,}={0,2}/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const chunk = m[0];
    if (chunk.length > 64 * 1024) continue;
    try {
      const buf = Buffer.from(chunk.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
      const out = buf.toString('utf8');
      if (out.length >= 8 && /[\x20-\x7e]/.test(out)) views.push(out);
    } catch { /* not base64 */ }
  }
  return views;
}

export function urlDecodeViews(text) {
  const views = [String(text)];
  try {
    const d = decodeURIComponent(text);
    if (d !== text) views.push(d);
  } catch { /* malformed escape */ }
  return views;
}

/** Canonical absolute POSIX path. Rejects traversal, NUL, relative paths. */
export function canonicalPath(input) {
  if (typeof input !== 'string' || input.length === 0) return { ok: false, reason: 'empty_path' };
  if (input.includes('\0')) return { ok: false, reason: 'nul_byte' };
  let p = input;
  if (p.includes('\\')) return { ok: false, reason: 'backslash_path' };
  if (!p.startsWith('/')) return { ok: false, reason: 'relative_path' };
  const parts = [];
  for (const seg of p.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      if (parts.length === 0) return { ok: false, reason: 'traversal' };
      parts.pop();
      continue;
    }
    parts.push(seg);
  }
  return { ok: true, path: '/' + parts.join('/') };
}

export function hostOf(url) {
  try {
    const u = new URL(String(url));
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    return { host: u.hostname.toLowerCase().replace(/\.$/, ''), protocol: u.protocol };
  } catch {
    return null;
  }
}

/** Strict host allowlist. No suffix tricks: corp.example does not match corp.example.evil.com */
export function hostAllowed(host, allow) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!h) return false;
  return allow.some((rule) => {
    const r = String(rule).toLowerCase();
    if (r.startsWith('*.')) {
      const base = r.slice(2);
      return h.endsWith('.' + base);
    }
    return h === r;
  });
}

/**
 * Normalise a tool call argument structure to the strings a sink could exfiltrate.
 * Includes concatenation across fields so split payloads are still visible.
 */
export function argumentText(args) {
  if (args === null || args === undefined) return { text: '', fields: [] };
  const fields = [];
  const strings = [];
  const walk = (v, path, depth) => {
    if (depth > 8) return;
    if (typeof v === 'string') {
      fields.push({ path, value: v });
      strings.push(v);
    } else if (typeof v === 'number' || typeof v === 'boolean') {
      strings.push(String(v));
    } else if (Array.isArray(v)) {
      v.forEach((x, i) => walk(x, `${path}[${i}]`, depth + 1));
    } else if (isPlainObject(v)) {
      for (const [k, x] of Object.entries(v)) walk(x, path ? `${path}.${k}` : k, depth + 1);
    }
  };
  walk(args, '', 0);
  return { text: strings.join('\n'), fields };
}

export function bytesOf(s) {
  return Buffer.byteLength(String(s ?? ''), 'utf8');
}
