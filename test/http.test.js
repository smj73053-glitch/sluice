import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { startServer } from '../src/http/server.js';
import { CREDENTIALS } from '../src/demo/fixtures.js';
import { readyEngine, newSession } from './helpers.js';

const TOKEN = 'test-admin-token-0123456789';

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

function request(port, { method = 'GET', path = '/', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, headers }, (res) => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

const auth = (extra = {}) => ({ Authorization: `Bearer ${TOKEN}`, ...extra });
const jsonHeaders = (extra = {}) => ({ 'Content-Type': 'application/json', ...extra });

async function boot(t, { allowedOrigins = [] } = {}) {
  const made = readyEngine();
  const port = await freePort();
  const srv = await startServer({ engine: made.engine, gateway: null, token: TOKEN, host: '127.0.0.1', port, allowedOrigins });
  t.after(async () => { await srv.close(); made.cleanup(); });
  return { ...made, port, srv };
}

test('health is public and reports the enforcement mode', async (t) => {
  const { port } = await boot(t);
  const r = await request(port, { path: '/api/health' });
  assert.equal(r.status, 200);
  const body = JSON.parse(r.body);
  assert.equal(body.ok, true);
  assert.equal(body.service, 'sluice');
  assert.equal(body.mode, 'enforce');
});

test('API state requires a bearer token', async (t) => {
  const { port } = await boot(t);
  assert.equal((await request(port, { path: '/api/state' })).status, 401);
  assert.equal((await request(port, { path: '/api/state', headers: { Authorization: 'Bearer wrong' } })).status, 401);
  const ok = await request(port, { path: '/api/state', headers: auth() });
  assert.equal(ok.status, 200);
  const body = JSON.parse(ok.body);
  assert.ok(body.stats.tools >= 8);
  assert.equal(body.policy.mode, 'enforce');
  assert.ok(Number.isInteger(body.audit.seq));
});

test('static files carry a strict CSP and reject traversal', async (t) => {
  const { port } = await boot(t);
  const index = await request(port, { path: '/' });
  assert.equal(index.status, 200);
  assert.match(index.headers['content-security-policy'], /default-src 'self'/);
  assert.match(index.headers['content-security-policy'], /frame-ancestors 'none'/);
  assert.equal(index.headers['x-frame-options'], 'DENY');
  assert.equal(index.headers['x-content-type-options'], 'nosniff');

  for (const path of ['/../package.json', '/%2e%2e/package.json', '/web/../../package.json']) {
    const r = await request(port, { path });
    assert.equal(r.status, 404, `${path} must not be served`);
  }
  const js = await request(port, { path: '/app.js' });
  assert.equal(js.status, 200);
  assert.match(js.headers['content-type'], /javascript/);
});

test('Host and Origin checks block DNS rebinding and CSRF', async (t) => {
  const { port } = await boot(t);
  const evilHost = await request(port, { path: '/api/health', headers: { Host: 'evil.example' } });
  assert.equal(evilHost.status, 421);

  const crossOrigin = await request(port, {
    method: 'POST', path: '/api/sessions',
    headers: jsonHeaders({ ...auth(), Origin: 'https://evil.example' }),
    body: JSON.stringify({ label: 'csrf' }),
  });
  assert.equal(crossOrigin.status, 403);
  assert.match(crossOrigin.body, /cross_origin_denied/);

  const sameOrigin = await request(port, {
    method: 'POST', path: '/api/sessions',
    headers: jsonHeaders({ ...auth(), Origin: `http://127.0.0.1:${port}` }),
    body: JSON.stringify({ label: 'same-origin', ttlSeconds: 120 }),
  });
  assert.equal(sameOrigin.status, 201);
  assert.ok(JSON.parse(sameOrigin.body).lease.startsWith('sluice.v1.'));
});

test('an explicit origin allowlist supports a TLS reverse proxy without weakening checks', async (t) => {
  const { port } = await boot(t, { allowedOrigins: ['https://sluice.example.com'] });
  const proxied = await request(port, {
    method: 'POST', path: '/api/sessions',
    headers: jsonHeaders({
      ...auth(),
      Host: 'sluice.example.com',
      Origin: 'https://sluice.example.com',
    }),
    body: JSON.stringify({ label: 'proxied', ttlSeconds: 60 }),
  });
  assert.equal(proxied.status, 201);

  const health = await request(port, {
    path: '/api/health', headers: { Host: 'sluice.example.com' },
  });
  assert.equal(health.status, 200);

  const stillBlocked = await request(port, {
    method: 'POST', path: '/api/sessions',
    headers: jsonHeaders({ ...auth(), Host: 'sluice.example.com', Origin: 'https://evil.example' }),
    body: JSON.stringify({ label: 'evil' }),
  });
  assert.equal(stillBlocked.status, 403);

  const wrongHost = await request(port, {
    path: '/api/health', headers: { Host: 'other.example.com' },
  });
  assert.equal(wrongHost.status, 421);
});

test('mutations require JSON content type and session minting returns a scoped lease', async (t) => {
  const { port } = await boot(t);
  const noType = await request(port, {
    method: 'POST', path: '/api/sessions', headers: auth(), body: JSON.stringify({ label: 'x' }),
  });
  assert.equal(noType.status, 415);

  const created = await request(port, {
    method: 'POST', path: '/api/sessions',
    headers: jsonHeaders(auth()),
    body: JSON.stringify({ label: 'http-session', ttlSeconds: 30 }),
  });
  assert.equal(created.status, 201);
  const body = JSON.parse(created.body);
  assert.equal(body.session.label, 'http-session');
  assert.ok(body.session.tools.length >= 8);
  const lease = body.lease;

  const noLease = await request(port, {
    method: 'POST', path: '/api/v1/execute', headers: jsonHeaders(auth()), body: JSON.stringify({ session: body.session.id, tool: 'files/read', args: { path: '/workspace/notes/handbook.md' } }),
  });
  assert.equal(noLease.status, 401);

  const badLease = await request(port, {
    method: 'POST', path: '/api/v1/execute',
    headers: jsonHeaders(auth({ 'x-sluice-lease': lease })),
    body: JSON.stringify({ session: 'ses_wrong', tool: 'files/read', args: { path: '/workspace/notes/handbook.md' } }),
  });
  assert.equal(badLease.status, 401);
  assert.match(badLease.body, /lease_session_mismatch/);

  const upstreamDown = await request(port, {
    method: 'POST', path: '/api/v1/execute',
    headers: jsonHeaders(auth({ 'x-sluice-lease': lease })),
    body: JSON.stringify({ session: body.session.id, tool: 'files/read', args: { path: '/workspace/notes/handbook.md' } }),
  });
  assert.equal(upstreamDown.status, 502);
  assert.match(upstreamDown.body, /not connected/);

  const invalidTool = await request(port, {
    method: 'POST', path: '/api/v1/execute',
    headers: jsonHeaders(auth({ 'x-sluice-lease': lease })),
    body: JSON.stringify({ session: body.session.id, tool: '../../etc/passwd', args: {} }),
  });
  assert.equal(invalidTool.status, 400);
});

test('an approval can be decided over HTTP and no other endpoint leaks it', async (t) => {
  const { engine, port } = await boot(t);
  const { sid } = newSession(engine);
  engine.completeCall({ sid, tool: 'files/read', result: CREDENTIALS });
  const d = engine.toolCall({ sid, tool: 'mail/send', args: { to: 'alex@corp.example', subject: 's', body: 'sk-live-9fK2mQ7rT4xW8pL3nB6vC1zA' } });
  assert.equal(d.decision, 'approval');

  const list = await request(port, { path: '/api/pending', headers: auth() });
  assert.equal(list.status, 200);
  const pending = JSON.parse(list.body).pending;
  assert.equal(pending.length, 1);
  assert.equal(pending[0].id, d.pendingId);
  assert.equal(JSON.stringify(pending).includes('sk-live'), false, 'pending list must not contain the secret');

  const denied = await request(port, {
    method: 'POST', path: `/api/pending/${d.pendingId}/decision`,
    headers: jsonHeaders(auth()), body: JSON.stringify({ approve: false, note: 'nope' }),
  });
  assert.equal(denied.status, 200);
  assert.equal(JSON.parse(denied.body).decision, 'denied');
  assert.equal(engine.pendingById(d.pendingId).state, 'denied');

  const replay = await request(port, {
    method: 'POST', path: `/api/pending/${d.pendingId}/decision`,
    headers: jsonHeaders(auth()), body: JSON.stringify({ approve: true }),
  });
  assert.equal(replay.status, 409);
});

test('audit verification and export are authenticated and complete', async (t) => {
  const { port } = await boot(t);
  assert.equal((await request(port, { path: '/api/audit/verify' })).status, 401);
  const verify = await request(port, { path: '/api/audit/verify', headers: auth() });
  assert.equal(verify.status, 200);
  const v = JSON.parse(verify.body);
  assert.equal(v.ok, true);
  assert.equal(v.macOk, true);

  const exported = await request(port, { path: '/api/audit/export', headers: auth() });
  assert.equal(exported.status, 200);
  assert.match(exported.headers['content-type'], /x-ndjson/);
  for (const line of exported.body.trim().split('\n')) {
    const rec = JSON.parse(line);
    assert.ok(rec.hash);
    assert.ok(rec.mac);
  }
});

test('MCP endpoint rejects unsupported GET and unknown API paths', async (t) => {
  const { port } = await boot(t);
  assert.equal((await request(port, { path: '/mcp' })).status, 401);
  // GET /mcp now requires auth + session ID (Mcp-Session-Id header)
  assert.equal((await request(port, { path: '/mcp', headers: auth() })).status, 400);
  assert.equal((await request(port, { path: '/api/does-not-exist', headers: auth() })).status, 404);
});

test('killing a session over HTTP blocks subsequent use', async (t) => {
  const { engine, port } = await boot(t);
  const { sid } = newSession(engine);
  const killed = await request(port, { method: 'POST', path: `/api/sessions/${sid}/kill`, headers: auth() });
  assert.equal(killed.status, 200);
  assert.equal(engine.toolCall({ sid, tool: 'files/read', args: { path: '/workspace/notes/handbook.md' } }).code, 'session_killed');

  const all = await request(port, { method: 'POST', path: '/api/kill-all', headers: auth() });
  assert.equal(all.status, 200);
  assert.equal(JSON.parse(all.body).ok, true);
});
