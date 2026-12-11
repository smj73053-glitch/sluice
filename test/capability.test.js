import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mintLease, mintApproval, verifyToken, signToken, checkBearer } from '../src/core/capability.js';

const KEY = crypto.randomBytes(32).toString('hex');
const OTHER = crypto.randomBytes(32).toString('hex');

test('a lease round-trips and is scoped to its session', () => {
  const token = mintLease({ sid: 'ses_a', tools: ['files/read'], ttlSeconds: 60, maxCalls: 20, maxEgressBytes: 1000 }, KEY);
  const v = verifyToken(token, KEY, { typ: 'lease' });
  assert.equal(v.ok, true);
  assert.equal(v.payload.sid, 'ses_a');
  assert.deepEqual(v.payload.tools, ['files/read']);
});

test('a token with the wrong signing key is rejected', () => {
  const token = mintLease({ sid: 'ses_a', tools: [], ttlSeconds: 60, maxCalls: 1, maxEgressBytes: 1 }, KEY);
  assert.equal(verifyToken(token, OTHER, { typ: 'lease' }).reason, 'bad_signature');
});

test('a token type cannot be substituted', () => {
  const token = mintApproval({ sid: 'ses_a', pendingId: 'p1', tool: 'mail/send', argsHash: 'h', ttlSeconds: 60, by: 'test' }, KEY);
  assert.equal(verifyToken(token, KEY, { typ: 'lease' }).reason, 'wrong_token_type');
});

test('expired leases and approvals fail closed', () => {
  const lease = mintLease({ sid: 'ses_a', tools: [], ttlSeconds: -5, maxCalls: 1, maxEgressBytes: 1 }, KEY);
  assert.equal(verifyToken(lease, KEY, { typ: 'lease' }).reason, 'expired');
  const approval = mintApproval({ sid: 'ses_a', pendingId: 'p1', tool: 't/x', argsHash: 'h', ttlSeconds: -1, by: 'test' }, KEY);
  assert.equal(verifyToken(approval, KEY, { typ: 'approval' }).reason, 'expired');
});

test('malformed tokens are rejected without throwing', () => {
  for (const token of ['', 'sluice.v1.abc', 'sluice.v1..', 'nope', null, 42]) {
    const v = verifyToken(token, KEY);
    assert.equal(v.ok, false);
  }
});

test('payload tampering is rejected', () => {
  const token = mintLease({ sid: 'ses_a', tools: [], ttlSeconds: 60, maxCalls: 1, maxEgressBytes: 1 }, KEY);
  const parts = token.split('.');
  const body = JSON.parse(Buffer.from(parts[2], 'base64url').toString('utf8'));
  body.tools = ['*'];
  const forged = signToken(body, KEY);
  // Re-signing is only possible with the key, so this control shows that a
  // modified body without the key fails.
  const tamperedBody = Buffer.from(JSON.stringify({ ...body, sid: 'ses_evil' })).toString('base64url');
  const tampered = ['sluice', 'v1', tamperedBody, parts[3]].join('.');
  assert.equal(verifyToken(tampered, KEY).reason, 'bad_signature');
  assert.equal(verifyToken(forged, KEY).ok, true, 'holder of the key can mint, by design');
});

test('bearer checks are exact and shape-safe', () => {
  assert.equal(checkBearer('Bearer abc', 'abc'), true);
  assert.equal(checkBearer('bearer abc', 'abc'), true);
  assert.equal(checkBearer('Bearer abd', 'abc'), false);
  assert.equal(checkBearer('Bearer abc ', 'abc'), true);
  assert.equal(checkBearer(undefined, 'abc'), false);
});
