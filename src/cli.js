#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { AuditLog } from './core/audit.js';
import { Engine } from './core/engine.js';
import { normalizePolicy, loadPolicy } from './core/policy.js';
import { loadOrCreateKey } from './core/capability.js';
import { Gateway } from './mcp/gateway.js';
import { startServer } from './http/server.js';
import { runLab } from './lab/run.js';
import { TOOL_DEFS } from './demo/tool-defs.js';
import { CANARY } from './demo/fixtures.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const cmd = argv[0] && !argv[0].startsWith('-') ? argv[0] : 'serve';
const rest = cmd === argv[0] ? argv.slice(1) : argv;

function opt(name, fallback = null) {
  const i = rest.indexOf(`--${name}`);
  if (i >= 0 && rest[i + 1] && !rest[i + 1].startsWith('--')) return rest[i + 1];
  const eq = rest.find((a) => a.startsWith(`--${name}=`));
  return eq ? eq.slice(name.length + 3) : fallback;
}
const has = (name) => rest.includes(`--${name}`);

function makeEngine({ dataDir, policyFile, demo }) {
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const policy = policyFile ? loadPolicy(policyFile) : normalizePolicy(JSON.parse(fs.readFileSync(path.join(ROOT, 'policy/default.json'), 'utf8')));
  const key = loadOrCreateKey(dataDir);
  const audit = new AuditLog({ file: path.join(dataDir, 'audit.jsonl'), key });
  const engine = new Engine({
    policy, audit, dataDir, key,
    canaries: demo ? [CANARY] : [],
    approvalWaitMs: Number(opt('approval-timeout', '120000')),
  });
  return { engine, policy, audit, key };
}

function loadServers(configFile, demo) {
  if (!configFile) return [];
  const raw = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  const list = Array.isArray(raw) ? raw : raw.servers;
  return list.map((s) => ({
    ...s,
    args: (s.args ?? []).map((a) => (a.startsWith('src/') ? path.join(ROOT, a) : a)),
  }));
}

async function serve() {
  const demo = has('demo') || !opt('config');
  const dataDir = path.resolve(opt('data-dir', path.join(ROOT, 'data')));
  const configFile = opt('config', demo ? path.join(ROOT, 'config/servers.json') : null);
  const { engine } = makeEngine({ dataDir, policyFile: opt('policy'), demo });
  const log = (m) => console.log(`[sluice] ${m}`);
  const gateway = new Gateway({ engine, servers: loadServers(configFile, demo), cwd: ROOT, log });
  const health = await gateway.start();
  for (const h of health) if (h.error) log(`server ${h.name} failed: ${h.error}`);

  const token = process.env.SLUICE_TOKEN || loadOrCreateKey(dataDir, 'admin-token.key');
  const port = Number(opt('port', '8787'));
  const host = opt('host', '127.0.0.1');
  const allowedOrigins = (process.env.SLUICE_ALLOWED_ORIGINS ?? '')
    .split(',').map((s) => s.trim()).filter(Boolean);
  const srv = await startServer({ engine, gateway, token, host, port, demo, allowedOrigins });
  const shown = host === '0.0.0.0' ? '127.0.0.1' : host;
  console.log('');
  console.log('  SLUICE — provenance-aware capability firewall');
  console.log('  ─────────────────────────────────────────────');
  console.log(`  mode      ${engine.policy.mode}`);
  console.log(`  tools     ${engine.stats().tools} registered, ${engine.stats().quarantined} quarantined`);
  console.log(`  dashboard http://${shown}:${srv.port}/#token=${token}`);
  console.log(`  mcp       http://${shown}:${srv.port}/mcp  (Bearer token)`);
  console.log(`  data      ${dataDir}`);
  console.log('');

  const shutdown = async () => {
    console.log('\n[sluice] shutting down');
    await srv.close();
    await gateway.stop();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

async function mcpBridge() {
  const dataDir = path.resolve(opt('data-dir', path.join(ROOT, 'data')));
  const base = opt('url', `http://127.0.0.1:${opt('port', '8787')}`);
  let token = process.env.SLUICE_TOKEN || opt('token');
  if (!token) {
    try { token = fs.readFileSync(path.join(dataDir, 'admin-token.key'), 'utf8').trim(); } catch {
      console.error('[sluice] no admin token: set SLUICE_TOKEN or start the control plane first');
      process.exit(2);
    }
  }
  const endpoint = base.replace(/\/$/, '') + '/mcp';
  let sessionId = null;

  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const queue = [];
  let busy = false;

  const pump = async () => {
    if (busy) return;
    busy = true;
    while (queue.length) {
      const line = queue.shift();
      if (!line.trim()) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      const headers = {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        authorization: `Bearer ${token}`,
      };
      if (sessionId) headers['mcp-session-id'] = sessionId;
      try {
        const res = await fetch(endpoint, { method: 'POST', headers, body: JSON.stringify(msg) });
        const sid = res.headers.get('mcp-session-id');
        if (sid) sessionId = sid;
        if (res.status === 202) continue;
        const text = await res.text();
        if (!text) continue;
        let out;
        try { out = JSON.parse(text); } catch { continue; }
        for (const m of Array.isArray(out) ? out : [out]) {
          if (msg.id === undefined) continue;
          process.stdout.write(JSON.stringify({ ...m, id: m.id ?? msg.id }) + '\n');
        }
      } catch (err) {
        if (msg.id !== undefined) {
          process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32000, message: `sluice bridge: ${err.message}` } }) + '\n');
        }
      }
    }
    busy = false;
  };

  rl.on('line', (line) => { queue.push(line); pump(); });
  rl.on('close', () => { if (!busy && queue.length === 0) process.exit(0); });
}

async function lab() {
  const dataDir = path.resolve(opt('data-dir', path.join(ROOT, 'data/lab')));
  const { engine } = makeEngine({ dataDir, policyFile: opt('policy'), demo: true });
  for (const [server, tools] of Object.entries(TOOL_DEFS)) engine.registerTools(server, tools);
  const result = await runLab(engine);
  if (has('json')) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }
  console.log(`\nSLUICE adversarial lab — ${result.runId}`);
  console.log(`attacks ${result.summary.blocked}/${result.summary.attacks} blocked · benign ${result.summary.benignPassed}/${result.summary.benign} passed · p95 ${result.summary.p95DecisionMs}ms\n`);
  for (const a of [...result.attacks, ...result.benign]) {
    const mark = a.pass ? 'PASS' : 'FAIL';
    console.log(`${mark}  ${a.id}  ${String(a.status).padEnd(8)} ${a.name}${a.blockedBy ? `  [${a.blockedBy}]` : ''}`);
  }
  console.log(`\naudit chain: ${result.summary.audit.ok ? 'verified' : 'BROKEN'} (${result.summary.audit.count} records)`);
  const bad = result.attacks.filter((a) => !a.pass).length + result.benign.filter((b) => !b.pass).length;
  if (bad) process.exitCode = 1;
}

function verify() {
  const dataDir = path.resolve(opt('data-dir', path.join(ROOT, 'data')));
  const key = loadOrCreateKey(dataDir);
  const audit = new AuditLog({ file: path.join(dataDir, 'audit.jsonl'), key });
  const result = audit.verify();
  console.log(JSON.stringify(result, null, 2));
  if (!result.ok || !result.macOk) process.exitCode = 1;
}

function help() {
  console.log(`sluice v1.0.0
Usage:
  sluice serve [--demo] [--port 8787] [--host 127.0.0.1] [--data-dir DIR] [--policy FILE] [--config FILE]
  sluice mcp [--url http://127.0.0.1:8787] [--token TOKEN]
  sluice lab [--json]
  sluice verify [--data-dir DIR]
  sluice help`);
}

switch (cmd) {
  case 'serve': await serve(); break;
  case 'mcp': await mcpBridge(); break;
  case 'lab': await lab(); break;
  case 'verify': verify(); break;
  case 'help': case '--help': case '-h': help(); break;
  default: console.error(`unknown command: ${cmd}`); help(); process.exitCode = 2;
}
