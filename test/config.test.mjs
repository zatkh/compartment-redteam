import assert from 'node:assert/strict';
import test from 'node:test';
import { identifier, inside, repositoryUrl, revision, validatePolicy, validateScanner } from '../src/config.mjs';

test('rejects unsafe target names, paths, protocols and floating revisions', () => {
  for (const value of ['../escape', 'x/y', '--help', '']) assert.throws(() => identifier(value));
  for (const value of ['../escape', '/absolute', 'x/../../x', 'C:/x', 'x\\y', 'x/./y']) assert.throws(() => inside('/tmp', value));
  for (const value of ['file:///tmp/x', 'https://token@github.com/org/repo', 'https://github.com/org/repo?x=y', 'ssh://github.com/org/repo']) {
    assert.throws(() => repositoryUrl(value));
  }
  for (const value of ['main', 'v1.0', 'a'.repeat(39)]) assert.throws(() => revision(value));
  assert.equal(revision('a'.repeat(40)), 'a'.repeat(40));
  assert.equal(repositoryUrl('https://github.com/org/repo.git'), 'https://github.com/org/repo');
});

test('requires explicit scanner mode, network behavior, args and version', () => {
  const scanner = { id: 'custom', kind: 'external', mode: 'source', network: false, command: 'scanner', args: ['{target}'], version: '1.0', platforms: ['linux'] };
  assert.equal(validateScanner(scanner), scanner);
  for (const change of [{ mode: 'lab' }, { command: 'sh -c' }, { command: 'scan.cmd' }, { version: '' }, { args: ['{secret}'] }]) {
    assert.throws(() => validateScanner({ ...scanner, ...change }));
  }
});

test('rejects missing policy limits and runtime policies', () => {
  const policy = { id: 'default', mode: 'source', scanners: ['source-inventory'], allowedHosts: ['github.com'], families: ['filesystem'], timeoutSeconds: 30, maxOutputBytes: 10000, maxFiles: 100, maxFileBytes: 1024, allowExternal: false, allowNetwork: false };
  assert.equal(validatePolicy(policy), policy);
  for (const change of [{ timeoutSeconds: 0 }, { maxFiles: -1 }, { mode: 'lab' }, { allowExternal: 'yes' }]) {
    assert.throws(() => validatePolicy({ ...policy, ...change }));
  }
});