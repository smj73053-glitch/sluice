import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AuditLog } from '../src/core/audit.js';

function tempLog(key = 'k'.repeat(64)) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sluice-audit-'));
  return { dir, file: path.join(dir, 'audit.jsonl'), key };
}

test('append builds a verifiable chain that survives reload', (t) => {
  const { dir, file, key } = tempLog();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const a = new AuditLog({ file, key });
  a.append('one', { x: 1 });
  a.append('two', { x: 2 });
  a.append('three', { x: 3 });
  const v = a.verify();
  assert.equal(v.ok, true);
  assert.equal(v.macOk, true);
  assert.equal(v.count, 3);

  const b = new AuditLog({ file, key });
  assert.equal(b.seq, 3);
  b.append('four', { x: 4 });
  assert.equal(b.verify().count, 4);
});

test('editing record data is detected as a hash mismatch', (t) => {
  const { dir, file, key } = tempLog();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const a = new AuditLog({ file, key });
  a.append('one', { amount: 1 });
  a.append('two', { amount: 2 });
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
  const rec = JSON.parse(lines[0]);
  rec.data.amount = 999;
  lines[0] = JSON.stringify(rec);
  fs.writeFileSync(file, lines.join('\n') + '\n');
  const v = a.verify();
  assert.equal(v.ok, false);
  assert.equal(v.reason, 'hash_mismatch');
});

test('removing a record is detected as a sequence break', (t) => {
  const { dir, file, key } = tempLog();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const a = new AuditLog({ file, key });
  a.append('one', {});
  a.append('two', {});
  a.append('three', {});
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
  fs.writeFileSync(file, [lines[0], lines[2]].join('\n') + '\n');
  const v = a.verify();
  assert.equal(v.ok, false);
  assert.equal(v.reason, 'sequence_break');
});

test('a forged record with a stale MAC is reported as macOk=false', (t) => {
  const { dir, file, key } = tempLog();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const a = new AuditLog({ file, key });
  a.append('one', {});
  const rec = JSON.parse(fs.readFileSync(file, 'utf8').trim());
  rec.mac = 'f'.repeat(64);
  fs.writeFileSync(file, JSON.stringify(rec) + '\n');
  const v = a.verify();
  assert.equal(v.ok, true, 'the hash chain itself is intact');
  assert.equal(v.macOk, false, 'the HMAC authenticates the record');
});

test('the in-memory buffer is bounded while the file keeps everything', (t) => {
  const { dir, file, key } = tempLog();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const a = new AuditLog({ file, key, maxMemory: 2 });
  for (let i = 0; i < 10; i++) a.append('event', { i });
  assert.equal(a.events.length, 2);
  assert.equal(a.list({ limit: 3 }).length, 2);
  assert.equal(a.verify().count, 10);
});
