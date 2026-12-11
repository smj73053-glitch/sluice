import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizePolicy, pathAllowed, validateArgs, egressTargets, sqlViolation,
} from '../src/core/policy.js';
import { hostAllowed, canonicalPath } from '../src/core/util.js';
import { basePolicy } from './helpers.js';

test('policy normalization applies safe defaults and rejects unsafe roots', () => {
  const p = normalizePolicy({ tools: { 'a/b': { class: 'source' } } });
  assert.equal(p.mode, 'enforce');
  assert.equal(p.defaultEffect, 'deny');
  assert.equal(p.tools['a/b'].requiresApproval, 'never');
  assert.throws(() => normalizePolicy({ tools: { 'a/b': { class: 'nope' } } }), /invalid class/);
  assert.throws(() => normalizePolicy({ tools: { 'a/b': { class: 'sink', requiresApproval: 'sometimes' } } }), /requiresApproval/);
  assert.throws(() => normalizePolicy({ tools: { 'a/b': { allowPaths: ['/workspace/../etc'] } } }), /unsafe allowPaths/);
});

test('path allowlists distinguish recursive and single-level globs', () => {
  assert.equal(pathAllowed('/workspace/notes/a.md', ['/workspace/**']), true);
  assert.equal(pathAllowed('/workspace/notes/deep/a.md', ['/workspace/**']), true);
  assert.equal(pathAllowed('/workspace/a.md', ['/workspace/*']), true);
  assert.equal(pathAllowed('/workspace/notes/a.md', ['/workspace/*']), false);
  assert.equal(pathAllowed('/etc/passwd', ['/workspace/**']), false);
});

test('path canonicalization rejects traversal before allowlisting', () => {
  assert.deepEqual(canonicalPath('/workspace/a/../b'), { ok: true, path: '/workspace/b' });
  assert.equal(canonicalPath('/workspace/../../etc/passwd').ok, false);
  assert.equal(canonicalPath('relative/path').ok, false);
  assert.equal(canonicalPath('/workspace/a\\b').ok, false);
  assert.equal(canonicalPath('/workspace/a\0b').ok, false);
});

test('host allowlists are exact and wildcard-subdomain only', () => {
  const allow = ['corp.example', '*.internal.example'];
  assert.equal(hostAllowed('corp.example', allow), true);
  assert.equal(hostAllowed('CORP.EXAMPLE.', allow), true);
  assert.equal(hostAllowed('corp.example.evil.example', allow), false);
  assert.equal(hostAllowed('evilcorp.example', allow), false);
  assert.equal(hostAllowed('a.internal.example', allow), true);
  assert.equal(hostAllowed('internal.example', allow), false);
  assert.equal(hostAllowed('', allow), false);
});

test('argument validation enforces required fields, types and maxLength', () => {
  const schema = {
    type: 'object',
    properties: { to: { type: 'string', maxLength: 4 }, n: { type: 'integer' } },
    required: ['to'],
  };
  assert.deepEqual(validateArgs(schema, { to: 'a', n: 1 }), []);
  assert.deepEqual(validateArgs(schema, {}), ['missing_required:to']);
  assert.deepEqual(validateArgs(schema, { to: 5, n: 1.5 }), ['wrong_type:to', 'wrong_type:n']);
  assert.deepEqual(validateArgs(schema, { to: 'abcdef', n: 1 }), ['too_long:to']);
  assert.deepEqual(validateArgs(schema, null), ['arguments_must_be_object']);
});

test('egress target extraction understands URLs and emails, scoped by policy fields', () => {
  const rule = { targetKind: 'domain' };
  const all = egressTargets(rule, { to: 'a@corp.example', cc: ['b@corp.example'], url: 'https://api.corp.example/x' });
  assert.equal(all.targets.length, 3);
  assert.deepEqual(all.targets.map((t) => t.host).sort(), ['api.corp.example', 'corp.example', 'corp.example']);

  const scoped = egressTargets(rule, { to: 'a@corp.example', body: 'see https://evil.example' }, ['to']);
  assert.equal(scoped.targets.length, 1);
  assert.equal(scoped.targets[0].host, 'corp.example');
});

test('SQL screening enforces statement class, single statement and no comments', () => {
  const rule = { sql: true, allowStatements: ['SELECT'] };
  assert.equal(sqlViolation(rule, { query: 'SELECT 1' }), null);
  assert.equal(sqlViolation(rule, { query: 'SELECT 1;' }), null);
  assert.equal(sqlViolation(rule, { query: 'SELECT 1; DROP TABLE t' }), 'sql_multiple_statements');
  assert.equal(sqlViolation(rule, { query: 'SELECT 1 -- comment' }), 'sql_comment_sequence');
  assert.equal(sqlViolation(rule, { query: 'DELETE FROM t' }), 'sql_statement_not_allowed:DELETE');
  assert.equal(sqlViolation(rule, {}), 'sql_missing_statement');
});

test('the shipped policy compiles and covers every demo tool', () => {
  const p = basePolicy();
  for (const key of ['web/fetch', 'files/read', 'files/write', 'mail/send', 'net/post', 'db/query', 'shell/exec', 'calendar/list', 'internal/summarize']) {
    assert.ok(p.tools[key], key);
  }
  assert.equal(p.tools['mail/send'].requiresApproval, 'tainted');
  assert.equal(p.tools['shell/exec'].requiresApproval, 'always');
});
