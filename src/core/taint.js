import { normalizeText, stripSeparators, tokenize, fingerprint, decodedViews, urlDecodeViews, maskSecret } from './util.js';

const SECRET_PATTERNS = [
  // OpenAI / Anthropic / generic sk- prefixed keys
  /\b(sk-[A-Za-z0-9_-]{16,})\b/g,
  // GitHub tokens
  /\b(gh[pousr]_[A-Za-z0-9]{20,})\b/g,
  /\b(github_pat_[A-Za-z0-9_]{20,})\b/g,
  // AWS access key ID
  /\b(AKIA[0-9A-Z]{16})\b/g,
  // Slack tokens
  /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/g,
  // Google API keys
  /\b(AIza[0-9A-Za-z_-]{30,})\b/g,
  // JWT tokens (generic)
  /\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
  // PEM private keys (PKCS#1, PKCS#8)
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{32,}?-----END [A-Z ]*PRIVATE KEY-----/g,
  // Email addresses
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  // Generic key=value patterns (expanded keywords)
  /\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key|client[_-]?secret|signing[_-]?key|encryption[_-]?key|webhook[_-]?secret|app[_-]?password|bot[_-]?token|auth[_-]?token|bearer[_-]?token|connection[_-]?string|database[_-]?url|db[_-]?url|mongo[_-]?uri|redis[_-]?url|amqp[_-]?url|jdbc[_-]?url)\s*[:=]\s*["']?([^\s"',;]{8,})/gi,
  // High-entropy base64-like strings (entropy-filtered below)
  /\b([A-Za-z0-9+/=_-]{40,})\b/g,
  // Bearer tokens in Authorization headers
  /\b(?:Bearer|bearer)\s+([A-Za-z0-9+/=_-]{20,})\b/g,
  // Connection strings (postgres, mysql, mongodb, redis, mssql)
  /\b(postgres(?:ql)?|mysql|mongodb|redis|mssql|sqlserver):\/\/[^\s"']{8,}/gi,
  // Azure AD / Entra ID client secrets
  /\b([A-Za-z0-9]{40,})\b/g,
  // GCP service account key JSON (detect via type field)
  /"type"\s*:\s*"service_account"/g,
  // Vercel / Netlify / Cloudflare tokens
  /\b(vrl_[A-Za-z0-9_-]{20,}|nfp_[A-Za-z0-9_-]{20,}|CF_API_TOKEN\s*[:=]\s*["']?[A-Za-z0-9_-]{20,})/gi,
  // Docker registry auth (base64 encoded user:pass)
  /\b(?:x-registry-auth|dockerconfigjson)\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{20,})/gi,
  // OpenSSH private keys
  /-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]{32,}?-----END OPENSSH PRIVATE KEY-----/g,
  // Credit card numbers (Luhn validated in extractSensitive)
  /\b(?:\d[ -]*?){13,19}\b/g,
];
const LEVELS = { public: 0, internal: 1, private: 2, secret: 3 };
export const levelRank = (l) => LEVELS[l] ?? 0;

function entropy(s) {
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function isLuhn(n) {
  const d = String(n).replace(/\D/g, '');
  if (d.length < 13 || d.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = d.length - 1; i >= 0; i--) {
    let x = Number(d[i]);
    if (alt) { x *= 2; if (x > 9) x -= 9; }
    sum += x;
    alt = !alt;
  }
  return sum % 10 === 0;
}

/** Values that an agent must not be able to move to an external sink unnoticed. */
export function extractSensitive(text) {
  const out = new Map();
  const src = String(text ?? '').slice(0, 2 * 1024 * 1024);
  const add = (value, kind) => {
    const v = String(value).trim();
    if (v.length < 8) return;
    const key = normalizeText(v);
    if (out.has(key)) return;
    out.set(key, { value: v, kind });
  };
  for (let i = 0; i < SECRET_PATTERNS.length; i++) {
    const re = SECRET_PATTERNS[i];
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(src)) !== null) {
      const v = m[1] || m[0];
      // Entropy filter for catch-all high-entropy pattern (index 10 = base64-like 40+ chars)
      if (i === 10 && v.length >= 40) {
        const compact = v.replace(/\s/g, '');
        if (/^[0-9A-Za-z+/=_-]+$/.test(compact) && entropy(compact) < 3.1) continue; // words, not keys
      }
      // For other long patterns, also apply entropy check
      if (v.length >= 40 && i !== 10) {
        const compact = v.replace(/\s/g, '');
        if (/^[0-9A-Za-z+/=_-]+$/.test(compact) && entropy(compact) < 3.1) continue;
      }
      add(v, re.source.includes('@') ? 'email' : 'secret');
      if (out.size > 64) break;
    }
  }
  for (const m of src.matchAll(/\b(?:\d[ -]*?){13,19}\b/g)) {
    const v = m[0].replace(/[ -]/g, '');
    if (isLuhn(v)) add(v, 'card');
  }
  return [...out.values()].map((s) => ({ ...s, masked: maskSecret(s.value), norm: normalizeText(s.value), stripped: stripSeparators(s.value) }));
}

/**
 * Per-session provenance store. Plaintext sensitive values live only in this
 * process' memory; audit records contain hashes and masked previews only.
 */
export class TaintStore {
  constructor({ maxTextBytes = 262144, maxShingles = 20000, minContentMatches = 2, maxSecrets = 512 } = {}) {
    this.maxTextBytes = maxTextBytes;
    this.maxShingles = maxShingles;
    this.minContentMatches = minContentMatches;
    this.maxSecrets = maxSecrets;
    this.secrets = [];
    this.shingles = new Map(); // fingerprint -> { tool, eventId, trust, sensitivity }
    this.sources = new Map(); // "tool|eventId" -> meta
    this.canaries = new Set();
    this.secretVariants = [];
  }

  issueCanary() {
    const token = 'SLUICE-CANARY-' + Math.random().toString(36).slice(2, 10).toUpperCase() + '-' + Date.now().toString(36).toUpperCase();
    this.canaries.add(token.toLowerCase());
    return token;
  }

  addCanary(token) {
    if (token) this.canaries.add(String(token).toLowerCase());
  }

  registerSecret(s) {
    if (this.secrets.length >= this.maxSecrets) return;
    const variants = new Set([s.norm, s.stripped].filter((x) => x.length >= 8));
    const raw = Buffer.from(s.value, 'utf8');
    variants.add(normalizeText(raw.toString('base64')));
    variants.add(normalizeText(raw.toString('base64url')));
    variants.add(normalizeText(raw.toString('hex')));
    // URL-encoded variants (single and double)
    variants.add(normalizeText(encodeURIComponent(s.value)));
    variants.add(normalizeText(encodeURIComponent(encodeURIComponent(s.value))));
    this.secrets.push({ ...s, variants: [...variants].filter((x) => x.length >= 8) });
  }

  /**
   * Fingerprint a tool result. Called by the gateway before forwarding output
   * to the agent, so provenance is recorded at the source.
   */
  ingest({ tool, eventId, text, trust = 'untrusted', sensitivity = 'public' }) {
    const body = String(text ?? '');
    const secrets = extractSensitive(body);
    for (const s of secrets) {
      this.registerSecret({ ...s, tool, eventId, trust, sensitivity });
    }
    const tokens = tokenize(body.slice(0, this.maxTextBytes));
    let shinglesAdded = 0;
    for (let i = 0; i + 2 < tokens.length && shinglesAdded < this.maxShingles; i++) {
      const fp = fingerprint(tokens[i] + ' ' + tokens[i + 1] + ' ' + tokens[i + 2]);
      if (!this.shingles.has(fp)) {
        this.shingles.set(fp, { tool, eventId, trust, sensitivity });
        shinglesAdded++;
      }
    }
    this.sources.set(`${tool}|${eventId}`, {
      tool, eventId, trust, sensitivity,
      secrets: secrets.length,
      shingles: shinglesAdded,
    });
    return { secrets: secrets.length, shingles: shinglesAdded, trust, sensitivity };
  }

  /** Inspect an outbound sink payload for provenance and secrets. */
  scan(input) {
    const raw = String(input ?? '');
    const views = [];
    const seen = new Set();
    const push = (v) => {
      const n = normalizeText(v);
      if (n && !seen.has(n)) { seen.add(n); views.push(n); }
    };

    // Recursive decoding: repeatedly apply urlDecodeViews + decodedViews
    // until no new views are produced (max 5 iterations).
    let currentViews = [raw];
    for (let iter = 0; iter < 5; iter++) {
      let newViews = [];
      for (const v of currentViews) {
        for (const u of urlDecodeViews(v)) {
          for (const d of decodedViews(u)) {
            newViews.push(d);
            push(d);
            push([...d].reverse().join(''));
          }
        }
      }
      // Deduplicate
      const uniqueNew = [...new Set(newViews)];
      if (uniqueNew.length === 0 || (uniqueNew.length === currentViews.length && uniqueNew.every((v, i) => v === currentViews[i]))) break;
      currentViews = uniqueNew;
    }

    const strippedViews = views.map((v) => stripSeparators(v));
    const canaryHit = [...this.canaries].some((c) =>
      views.some((v) => v.includes(c)) || strippedViews.some((v) => v.includes(stripSeparators(c))));

    const matchedSecrets = [];
    for (const s of this.secrets) {
      const hit = s.variants.some((variant) =>
        views.some((v) => v.includes(variant)) ||
        strippedViews.some((v) => v.includes(stripSeparators(variant))));
      if (hit) matchedSecrets.push(s);
    }

    // Content provenance: 3-token shingles copied from a source into the sink.
    // Requiring N distinct matches keeps ordinary prose from tripping the gate.
    const tokens = tokenize(raw.slice(0, 65536));
    const counts = new Map();
    for (let i = 0; i + 2 < tokens.length; i++) {
      const fp = fingerprint(tokens[i] + ' ' + tokens[i + 1] + ' ' + tokens[i + 2]);
      const owner = this.shingles.get(fp);
      if (!owner) continue;
      const key = owner.tool + '|' + owner.eventId;
      const entry = counts.get(key) || { owner, n: 0 };
      entry.n += 1;
      counts.set(key, entry);
    }
    const sources = new Map();
    const bump = (s, field, n = 1) => {
      const key = s.tool + '|' + s.eventId;
      const entry = sources.get(key) || {
        tool: s.tool, eventId: s.eventId, trust: s.trust,
        sensitivity: s.sensitivity, secrets: 0, contentShingles: 0,
      };
      entry[field] += n;
      sources.set(key, entry);
    };
    for (const s of matchedSecrets) bump(s, 'secrets');
    for (const { owner, n } of counts.values()) {
      if (n >= this.minContentMatches) bump(owner, 'contentShingles', n);
    }
    const list = [...sources.values()];
    const classes = {
      untrusted: list.some((s) => s.trust === 'untrusted'),
      private: list.some((s) => levelRank(s.sensitivity) >= LEVELS.private),
      secret: matchedSecrets.length > 0 || list.some((s) => levelRank(s.sensitivity) >= LEVELS.secret),
    };
    return {
      tainted: list.length > 0,
      canary: canaryHit,
      classes,
      sources: list,
      secrets: matchedSecrets.slice(0, 8).map((s) => ({ masked: s.masked, kind: s.kind, tool: s.tool, sensitivity: s.sensitivity })),
      secretCount: matchedSecrets.length,
      sample: matchedSecrets.slice(0, 3).map((s) => s.masked),
    };
  }
}
