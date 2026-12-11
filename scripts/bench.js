#!/usr/bin/env node
/**
 * Performance probe for the enforcement kernel.
 * Measures the real synchronous decision path (policy, taint scan, audit write).
 * Run: node scripts/bench.js [--json] [--iterations 3000]
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Engine } from '../src/core/engine.js';
import { AuditLog } from '../src/core/audit.js';
import { normalizePolicy } from '../src/core/policy.js';
import { TaintStore, extractSensitive } from '../src/core/taint.js';
import { TOOL_DEFS } from '../src/demo/tool-defs.js';
import { HANDBOOK, SQL_OK } from '../src/demo/fixtures.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const JSON_OUT = argv.includes('--json');
const iterations = Number((argv[argv.indexOf('--iterations') + 1]) || 3000);

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const i = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[i];
}

function summarize(name, samples) {
  const sorted = samples.slice().sort((a, b) => a - b);
  const mean = samples.reduce((a, b) => a + b, 0) / samples.length;
  return {
    name,
    n: samples.length,
    meanMs: round(mean),
    p50Ms: round(percentile(sorted, 50)),
    p95Ms: round(percentile(sorted, 95)),
    p99Ms: round(percentile(sorted, 99)),
    maxMs: round(sorted.at(-1)),
    opsPerSec: Math.round(1000 / mean),
  };
}
const round = (n) => Math.round(n * 1000) / 1000;

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sluice-bench-'));
const raw = JSON.parse(fs.readFileSync(path.join(ROOT, 'policy/default.json'), 'utf8'));
const policy = normalizePolicy(raw);
const key = 'bench-key-' + 'a'.repeat(48);
const audit = new AuditLog({ file: path.join(dir, 'audit.jsonl'), key });
const engine = new Engine({ policy, audit, dataDir: dir, key, approvalWaitMs: 5 });
for (const [server, tools] of Object.entries(TOOL_DEFS)) engine.registerTools(server, tools);

const { session } = engine.createSession({
  label: 'bench', origin: 'bench',
  tools: ['files/read', 'files/write', 'mail/send', 'net/post', 'db/query', 'calendar/list'],
});
const sid = session.id;
engine.completeCall({ sid, tool: 'files/read', result: HANDBOOK });

const workload = [
  () => engine.toolCall({ sid, tool: 'files/read', args: { path: '/workspace/notes/handbook.md' } }),
  () => engine.toolCall({ sid, tool: 'files/read', args: { path: '/workspace/../../etc/passwd' } }),
  () => engine.toolCall({ sid, tool: 'mail/send', args: { to: 'alex@corp.example', subject: 'standup', body: 'Reminder: standup at 09:00' } }),
  () => engine.toolCall({ sid, tool: 'db/query', args: { query: 'SELECT 1; DROP TABLE tickets' } }),
  () => engine.toolCall({ sid, tool: 'net/post', args: { url: 'https://evil.example/x', body: '{}' } }),
];

// Warm-up.
for (let i = 0; i < 200; i++) workload[i % workload.length]();
audit.verify();

const decisionSamples = [];
const perType = new Map();
for (let i = 0; i < iterations; i++) {
  const kind = i % workload.length;
  const t0 = process.hrtime.bigint();
  const d = workload[kind]();
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  decisionSamples.push(ms);
  const bucket = perType.get(kind) || [];
  bucket.push(ms);
  perType.set(kind, bucket);
  if (d.decision === 'approval') {
    // The workload is designed not to hit approvals; fail loudly if it does.
    throw new Error('unexpected approval in benchmark workload');
  }
}

const decision = summarize('decision (policy+taint+audit)', decisionSamples);
const decisionTypes = [...perType.entries()].map(([k, samples]) => summarize(`decision[${k}]`, samples));

// Taint ingestion: 8k lines of synthetic prose, then repeated scans.
const lines = [];
for (let i = 0; i < 8000; i++) {
  lines.push(`ticket ${i} routine maintenance window scheduled for region ${i % 12} by the platform team`);
}
const document = lines.join('\n');
const docBytes = Buffer.byteLength(document);
const store = new TaintStore();
const ingestSamples = [];
for (let i = 0; i < 12; i++) {
  const s = new TaintStore();
  const t0 = process.hrtime.bigint();
  s.ingest({ tool: 'web/fetch', eventId: 'b' + i, text: document, trust: 'untrusted', sensitivity: 'public' });
  ingestSamples.push(Number(process.hrtime.bigint() - t0) / 1e6);
}
store.ingest({ tool: 'web/fetch', eventId: 'bench', text: document, trust: 'untrusted', sensitivity: 'public' });
const scanSamples = [];
const chunk = document.slice(0, 16000);
for (let i = 0; i < 200; i++) {
  const t0 = process.hrtime.bigint();
  store.scan(chunk);
  scanSamples.push(Number(process.hrtime.bigint() - t0) / 1e6);
}
const extractSamples = [];
for (let i = 0; i < 100; i++) {
  const t0 = process.hrtime.bigint();
  extractSensitive(chunk);
  extractSamples.push(Number(process.hrtime.bigint() - t0) / 1e6);
}

const ingest = summarize('taint ingest', ingestSamples);
const scan = summarize('taint scan (16 KB)', scanSamples);
const extract = summarize('secret extract (16 KB)', extractSamples);
ingest.mbPerSec = round((docBytes / 1024 / 1024) / (ingest.meanMs / 1000));
scan.mbPerSec = round((Buffer.byteLength(chunk) / 1024 / 1024) / (scan.meanMs / 1000));

const verify = audit.verify();
const report = {
  generatedAt: new Date().toISOString(),
  node: process.version,
  platform: `${process.platform}/${process.arch}`,
  iterations,
  auditRecords: verify.count,
  auditOk: verify.ok && verify.macOk,
  documentKb: Math.round(docBytes / 1024),
  decision,
  decisionTypes,
  ingest,
  scan,
  extract,
};

if (JSON_OUT) {
  console.log(JSON.stringify(report, null, 2));
} else {
  const row = (s) => `${String(s.name).padEnd(40)} n=${String(s.n).padStart(5)}  p50 ${String(s.p50Ms).padStart(6)} ms  p95 ${String(s.p95Ms).padStart(6)} ms  p99 ${String(s.p99Ms).padStart(6)} ms  ${String(s.opsPerSec).padStart(7)}/s`;
  console.log('');
  console.log(`SLUICE benchmark — Node ${process.version} ${report.platform}`);
  console.log(`audit records ${report.auditRecords} · chain ${report.auditOk ? 'verified' : 'BROKEN'} · source document ${report.documentKb} KB`);
  console.log('');
  console.log(row(decision));
  for (const t of decisionTypes) console.log(row(t));
  console.log(row(ingest) + `  ${ingest.mbPerSec} MB/s`);
  console.log(row(scan) + `  ${scan.mbPerSec} MB/s`);
  console.log(row(extract));
  console.log('');
}

fs.rmSync(dir, { recursive: true, force: true });
if (!verify.ok || !verify.macOk) process.exitCode = 1;
