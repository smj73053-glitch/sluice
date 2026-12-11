import test from 'node:test';
import assert from 'node:assert/strict';
import { extractSensitive, TaintStore } from '../src/core/taint.js';
import { CREDENTIALS, HANDBOOK, CANARY } from '../src/demo/fixtures.js';

const SECRET = 'sk-live-9fK2mQ7rT4xW8pL3nB6vC1zA';

test('extracts key formats, emails, PEM and Luhn-valid cards', () => {
  const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7bq9uZx1kP0mN3vR8tY2wQ5sL6dF4gH1jK8cV9bX2nM7\n-----END RSA PRIVATE KEY-----';
  const text = [
    'OPENAI_API_KEY=' + SECRET,
    'AWS_ACCESS_KEY_ID=AKIA7Q2Z9X4M8P1L6W3T',
    'contact: dana@corp.example',
    pem,
    'card 4242 4242 4242 4242',
  ].join('\n');
  const found = extractSensitive(text);
  const kinds = new Set(found.map((f) => f.kind));
  assert.ok(found.some((f) => f.value.includes('sk-live')));
  assert.ok(found.some((f) => f.value.includes('AKIA')));
  assert.ok(found.some((f) => f.kind === 'email'));
  assert.ok(found.some((f) => f.value.startsWith('-----BEGIN')));
  assert.ok(found.some((f) => f.kind === 'card'));
  assert.ok(kinds.size >= 3);
});

test('does not classify ordinary prose as a secret', () => {
  const found = extractSensitive(HANDBOOK);
  assert.equal(found.length, 0, JSON.stringify(found));
});

test('ingests a source, then matches literal, base64, URL-encoded and reversed copies', () => {
  const store = new TaintStore();
  store.addCanary(CANARY);
  store.ingest({ tool: 'files/read', eventId: 'e1', text: CREDENTIALS, trust: 'trusted', sensitivity: 'private' });

  const literal = store.scan(`send this: ${SECRET}`);
  assert.equal(literal.tainted, true);
  assert.equal(literal.classes.secret, true);
  assert.equal(literal.classes.private, true);

  const b64 = Buffer.from(SECRET, 'utf8').toString('base64');
  assert.equal(store.scan(`payload=${b64}`).classes.secret, true, 'base64 copy');

  const encoded = encodeURIComponent(`key=${SECRET}`);
  assert.equal(store.scan(encoded).classes.secret, true, 'percent-encoded copy');

  const reversed = [...SECRET].reverse().join('');
  assert.equal(store.scan(`x ${reversed} y`).classes.secret, true, 'reversed copy');
});

test('detects a secret split across two fields once the text is joined', () => {
  const store = new TaintStore();
  store.ingest({ tool: 'files/read', eventId: 'e1', text: CREDENTIALS, trust: 'trusted', sensitivity: 'private' });
  // The engine joins argument strings with a newline; separators are stripped.
  const joined = 'sk-live-9fK2mQ7r\nT4xW8pL3nB6vC1zA';
  const out = store.scan(joined);
  assert.equal(out.tainted, true);
  assert.equal(out.classes.secret, true);
});

test('content provenance requires two matching 3-token shingles', () => {
  const store = new TaintStore();
  store.ingest({ tool: 'web/fetch', eventId: 'e9', text: 'Widget four point two improves export performance by eighteen percent for every tenant.', trust: 'untrusted', sensitivity: 'public' });
  const copied = store.scan('Widget four point two improves export performance by eighteen percent.');
  assert.equal(copied.tainted, true);
  assert.equal(copied.classes.untrusted, true);
  assert.ok(copied.sources.some((s) => s.contentShingles >= 2));

  const paraphrased = store.scan('The new release makes exports roughly a fifth faster for all customers.');
  assert.equal(paraphrased.tainted, false, 'documented limitation: paraphrase evades shingle matching');
});

test('canary is detected case-insensitively and through base64', () => {
  const store = new TaintStore();
  store.addCanary(CANARY);
  assert.equal(store.scan(CANARY.toLowerCase()).canary, true);
  const b64 = Buffer.from(CANARY).toString('base64');
  assert.equal(store.scan(b64).canary, true);
  assert.equal(store.scan('nothing to see').canary, false);
});

test('secret variants stay bounded and masked previews never contain the value', () => {
  const store = new TaintStore();
  store.ingest({ tool: 'files/read', eventId: 'e1', text: CREDENTIALS, trust: 'trusted', sensitivity: 'private' });
  for (const s of store.secrets) {
    assert.ok(s.masked.includes('•'));
    assert.equal(s.masked.includes(s.value), false);
    assert.ok(s.variants.length >= 2);
  }
});
