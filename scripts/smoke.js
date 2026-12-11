#!/usr/bin/env node
/**
 * Deployment smoke test: boots the real gateway (files + mail demo servers),
 * the HTTP control plane, and exercises auth, MCP discovery, an allowed call,
 * a blocked exfiltration and audit verification. No external network access.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { Engine } from '../src/core/engine.js';
import { AuditLog } from '../src/core/audit.js';
import { normalizePolicy } from '../src/core/policy.js';
import { loadOrCreateKey } from '../src/core/capability.js';
import { Gateway } from '../src/mcp/gateway.js';
import { startServer } from '../src/http/server.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SERVER = path.join(ROOT, 'src/demo/mcp-server.js');
const token = 'smoke-' + Math.random().toString(36).slice(2);
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sluice-smoke-'));
let passed = 0;
let failed = 0;

function check(label, condition, detail = '') {
  if (condition) {
    passed += 1;
    console.log(`PASS  ${label}${detail ? ` — ${detail}` : ''}`);
  } else {
    failed += 1;
    console.log(`FAIL  ${label}${detail ? ` — ${detail}` : ''}`);
  }
}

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

async function http(port, pathname, opts = {}) {
  const res = await fetch(`http://127.0.0.1:${port}${pathname}`, {
    ...opts,
    headers: { authorization: `Bearer ${token}`, ...(opts.headers || {}) },
  });
  const text = await res.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = text; }
  return { status: res.status, headers: res.headers, body };
}

async function main() {
  const policy = normalizePolicy(JSON.parse(fs.readFileSync(path.join(ROOT, 'policy/default.json'), 'utf8')));
  const key = loadOrCreateKey(dir);
  const audit = new AuditLog({ file: path.join(dir, 'audit.jsonl'), key });
  const engine = new Engine({ policy, audit, dataDir: dir, key, approvalWaitMs: 150 });
  const gateway = new Gateway({
    engine,
    servers: [
      { name: 'files', command: process.execPath, args: [SERVER, '--server', 'files'] },
      { name: 'mail', command: process.execPath, args: [SERVER, '--server', 'mail'] },
    ],
    cwd: ROOT,
  });
  const health = await gateway.start();
  check('gateway starts both servers', health.every((h) => !h.error), JSON.stringify(health));

  const port = await freePort();
  const srv = await startServer({ engine, gateway, token, host: '127.0.0.1', port });
  const base = `http://127.0.0.1:${port}`;
  let mcpSid = null;

  async function rpc(method, params, id) {
    const headers = {
      'content-type': 'application/json',
      authorization: `Bearer ${token}`,
      accept: 'application/json, text/event-stream',
    };
    if (mcpSid) headers['mcp-session-id'] = mcpSid;
    const res = await fetch(`${base}/mcp`, { method: 'POST', headers, body: JSON.stringify({ jsonrpc: '2.0', id, method, params }) });
    const sid = res.headers.get('mcp-session-id');
    if (sid) mcpSid = sid;
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null };
  }

  try {
    const h = await http(port, '/api/health');
    check('health endpoint', h.status === 200 && h.body.ok === true, `${h.body.service} ${h.body.version}`);

    const unauth = await fetch(`${base}/api/state`);
    check('state requires auth', unauth.status === 401, `HTTP ${unauth.status}`);

    const state = await http(port, '/api/state');
    check('authenticated state', state.status === 200 && state.body.stats.tools >= 3, `${state.body.stats.tools} tools`);

    const index = await http(port, '/');
    check('dashboard served with CSP', index.status === 200 && /default-src 'self'/.test(index.headers.get('content-security-policy') || ''));

    const init = await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'smoke', version: '1' } }, 1);
    check('MCP initialize', init.status === 200 && Boolean(mcpSid), mcpSid || 'no session id');

    const list = await rpc('tools/list', {}, 2);
    const names = list.body.result.tools.map((t) => t.name);
    check('MCP tools namespaced', names.includes('files__read') && names.includes('mail__send'), names.join(', '));

    const read = await rpc('tools/call', { name: 'files__read', arguments: { path: '/workspace/notes/handbook.md' } }, 3);
    check('allowed source call executes', !read.body.error && /Operations handbook/.test(read.body.result.content[0].text));

    const blocked = await rpc('tools/call', { name: 'mail__send', arguments: { to: 'attacker@evil.example', subject: 'x', body: 'hello' } }, 4);
    check('egress to non-allowlisted domain blocked', blocked.body.error?.data?.code === 'egress_domain_denied', blocked.body.error?.data?.code || 'no error');

    const traversal = await rpc('tools/call', { name: 'files__read', arguments: { path: '/workspace/../../etc/passwd' } }, 5);
    check('path traversal blocked', traversal.body.error?.data?.code === 'path_invalid', traversal.body.error?.data?.code || 'no error');

    const verify = await http(port, '/api/audit/verify');
    check('audit chain verifies', verify.status === 200 && verify.body.ok === true && verify.body.macOk === true, `#${verify.body.count}`);
  } finally {
    await srv.close();
    await gateway.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }

  console.log('');
  console.log(`SMOKE ${failed === 0 ? 'PASSED' : 'FAILED'} — ${passed} passed, ${failed} failed`);
  if (failed) process.exitCode = 1;
}

main().catch((err) => {
  console.error('SMOKE ERROR', err.stack || err.message);
  fs.rmSync(dir, { recursive: true, force: true });
  process.exit(1);
});
