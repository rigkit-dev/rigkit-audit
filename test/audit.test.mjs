import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { auditRepo } from '../cli.mjs';

const fx = name => fileURLToPath(new URL('./fixtures/' + name, import.meta.url));

test('risky config gets flagged and graded F', () => {
  const r = auditRepo(fx('bad'));
  const ids = r.findings.map(f => f.id);
  for (const id of ['claude.no-pretool-hook', 'claude.env-bash-bypass', 'claude.bypass-permissions', 'mcp.hardcoded-secret', 'mcp.unpinned-npx']) {
    assert.ok(ids.includes(id), id);
  }
  assert.equal(r.grade, 'F');
});

test('hardened config scores 100', () => {
  const r = auditRepo(fx('good'));
  assert.deepEqual(r.findings, []);
  assert.equal(r.score, 100);
});
