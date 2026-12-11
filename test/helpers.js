import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Engine } from '../src/core/engine.js';
import { AuditLog } from '../src/core/audit.js';
import { normalizePolicy } from '../src/core/policy.js';
import { loadOrCreateKey } from '../src/core/capability.js';
import { TOOL_DEFS } from '../src/demo/tool-defs.js';

export const POLICY_FILE = fileURLToPath(new URL('../policy/default.json', import.meta.url));

export function basePolicy(overrides = {}) {
  const raw = JSON.parse(fs.readFileSync(POLICY_FILE, 'utf8'));
  return normalizePolicy({ ...raw, ...overrides });
}

/** Isolated engine with its own data dir, audit key and tool registry. */
export function makeEngine({ policy = basePolicy(), canaries = [], approvalWaitMs = 40 } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sluice-test-'));
  const key = loadOrCreateKey(dir);
  const audit = new AuditLog({ file: path.join(dir, 'audit.jsonl'), key });
  const engine = new Engine({ policy, audit, dataDir: dir, key, approvalWaitMs, canaries });
  const cleanup = () => fs.rmSync(dir, { recursive: true, force: true });
  return { engine, audit, key, dir, cleanup };
}

export function registerAll(engine) {
  for (const [server, tools] of Object.entries(TOOL_DEFS)) engine.registerTools(server, tools);
  return engine;
}

export function readyEngine(opts = {}) {
  const made = makeEngine(opts);
  registerAll(made.engine);
  return made;
}

export function newSession(engine, tools = null, opts = {}) {
  const created = engine.createSession({ label: 'test-session', origin: 'test', tools, ...opts });
  return { sid: created.session.id, lease: created.lease, session: created.session };
}
