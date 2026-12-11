import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { b64url, unb64url, hmac, timingSafeStr, now } from './util.js';

const PREFIX = 'sluice.v1';

export function loadOrCreateKey(dir, name = 'secret.key') {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, name);
  try {
    return fs.readFileSync(file, 'utf8').trim();
  } catch {
    const key = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(file, key + '\n', { mode: 0o600 });
    return key;
  }
}

export function signToken(payload, key) {
  const body = b64url(JSON.stringify(payload));
  const mac = b64url(hmac(key, `${PREFIX}.${body}`));
  return `${PREFIX}.${body}.${mac}`;
}

export function verifyToken(token, key, { typ, at = now() } = {}) {
  if (typeof token !== 'string') return { ok: false, reason: 'missing_token' };
  const parts = token.split('.');
  if (parts.length !== 4 || parts[0] !== 'sluice' || parts[1] !== 'v1') return { ok: false, reason: 'malformed_token' };
  const [, , body, mac] = parts;
  if (!timingSafeStr(b64url(hmac(key, `${PREFIX}.${body}`)), mac)) return { ok: false, reason: 'bad_signature' };
  let payload;
  try { payload = JSON.parse(unb64url(body).toString('utf8')); } catch { return { ok: false, reason: 'bad_payload' }; }
  if (typ && payload.typ !== typ) return { ok: false, reason: 'wrong_token_type' };
  if (typeof payload.exp !== 'number' || payload.exp < at) return { ok: false, reason: 'expired' };
  return { ok: true, payload };
}

export function mintLease({ sid, tools, ttlSeconds, maxCalls, maxEgressBytes }, key) {
  const iat = now();
  return signToken({
    v: 1, typ: 'lease', sid, tools, iat,
    exp: iat + ttlSeconds * 1000,
    maxCalls, maxEgressBytes,
    jti: crypto.randomBytes(12).toString('hex'),
  }, key);
}

export function mintApproval({ sid, pendingId, tool, argsHash, ttlSeconds, by }, key) {
  const iat = now();
  return signToken({
    v: 1, typ: 'approval', sid, pendingId, tool, argsHash, by: String(by || 'operator'), iat,
    exp: iat + ttlSeconds * 1000,
    jti: crypto.randomBytes(12).toString('hex'),
  }, key);
}

/** Constant-shape admin bearer check. */
export function checkBearer(header, token) {
  if (typeof header !== 'string') return false;
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  return Boolean(m && timingSafeStr(m[1], token));
}
