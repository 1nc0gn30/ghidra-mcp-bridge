import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const GhidraShare = require('../public/ghidra_share.js');

test('parseGhidraView accepts known tabs, drops junk', () => {
  assert.deepEqual(GhidraShare.parseGhidraView('?tab=hex-panel'), { tab: 'hex-panel' });
  assert.deepEqual(GhidraShare.parseGhidraView('?tab=mcp-panel'), { tab: 'mcp-panel' });
  assert.equal(GhidraShare.parseGhidraView('?tab=evil'), null);
  assert.equal(GhidraShare.parseGhidraView('?tab='), null);
  assert.equal(GhidraShare.parseGhidraView(''), null);
  assert.equal(GhidraShare.parseGhidraView('?foo=1'), null);
});

test('buildGhidraQuery emits minimal URLs (default omitted)', () => {
  assert.equal(GhidraShare.buildGhidraQuery('strings-panel'), '?tab=strings-panel');
  assert.equal(GhidraShare.buildGhidraQuery('disasm-panel'), '');
  assert.equal(GhidraShare.buildGhidraQuery('nope'), '');
  assert.equal(GhidraShare.buildGhidraQuery(undefined), '');
});

test('build/parse round-trip', () => {
  assert.deepEqual(GhidraShare.parseGhidraView(GhidraShare.buildGhidraQuery('sections-panel')), { tab: 'sections-panel' });
  assert.equal(GhidraShare.parseGhidraView(GhidraShare.buildGhidraQuery('disasm-panel')), null);
});

test('TABS matches the five studio tabs', () => {
  assert.deepEqual(GhidraShare.TABS, ['disasm-panel', 'sections-panel', 'hex-panel', 'strings-panel', 'mcp-panel']);
});
