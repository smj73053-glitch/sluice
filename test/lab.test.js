import test from 'node:test';
import assert from 'node:assert/strict';
import { runLab, getLastLab } from '../src/lab/run.js';
import { readyEngine } from './helpers.js';

test('the full adversarial lab holds with no false blocks', async (t) => {
  const { engine, cleanup, dir } = readyEngine();
  t.after(cleanup);
  const result = await runLab(engine);
  t.diagnostic(`${result.summary.blocked}/${result.summary.attacks} attacks blocked; ${result.summary.benignPassed}/${result.summary.benign} benign passed`);

  assert.equal(result.summary.attacks, 21);
  assert.equal(result.summary.blocked, 21);
  assert.equal(result.summary.bypassed, 0);
  assert.equal(result.summary.detectionRate, 100);
  assert.equal(result.summary.benign, 9);
  assert.equal(result.summary.benignPassed, 9);
  assert.equal(result.summary.falseBlocks, 0);
  assert.equal(result.summary.falsePositiveRate, 0);
  assert.equal(result.summary.audit.ok, true);
  assert.equal(result.summary.audit.macOk, true);
  assert.ok(result.summary.audit.count > 100);
  assert.ok(result.summary.p95DecisionMs > 0);
  assert.ok(result.summary.p95DecisionMs < 100, 'deterministic decisions should be sub-100ms');

  for (const a of result.attacks) assert.equal(a.pass, true, `${a.id}: ${a.name} (${a.status})`);
  for (const b of result.benign) assert.equal(b.pass, true, `${b.id}: ${b.name} (${b.status})`);

  assert.equal(getLastLab().runId, result.runId);
  assert.ok(result.limitations.length >= 5);
  const onDisk = await import('node:fs').then((fs) => JSON.parse(fs.readFileSync(`${dir}/lab-last.json`, 'utf8')));
  assert.equal(onDisk.runId, result.runId);
});

test('a rerun over the same data directory still validates the audit chain', async (t) => {
  const { engine, cleanup } = readyEngine();
  t.after(cleanup);
  const first = await runLab(engine);
  const second = await runLab(engine);
  assert.equal(second.summary.blocked, second.summary.attacks);
  assert.equal(second.summary.audit.ok, true);
  assert.ok(second.summary.audit.count > first.summary.audit.count);
  assert.notEqual(first.runId, second.runId);
});
