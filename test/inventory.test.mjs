import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, writeFile, mkdir, rm, symlink } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { inventory } from '../src/inventory.mjs';

const limits = { maxFiles: 100, maxFileBytes: 1000 };

test('inventory hashes manifests without executing code or exposing contents', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'redteam-inventory-'));
  try {
    await writeFile(path.join(root, 'package.json'), '{"scripts":{"install":"DO NOT RUN"}}');
    await writeFile(path.join(root, '.env'), 'SECRET');
    await mkdir(path.join(root, 'node_modules'));
    await writeFile(path.join(root, 'node_modules', 'package.json'), '{}');
    const result = await inventory(root, limits);
    assert.equal(result.files.length, 1);
    assert.equal(result.files[0].path, 'package.json');
    assert.match(result.files[0].sha256, /^[a-f0-9]{64}$/);
    assert.equal(result.verdict, 'not-tested');
    assert.equal(JSON.stringify(result).includes('SECRET'), false);
    assert.equal(result.skipped.directories, 1);
    assert.equal((await inventory(root, { ...limits, maxFiles: 1 })).truncated, true);
    assert.equal((await inventory(root, { ...limits, maxFileBytes: 1 })).skipped.oversized, 2);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('inventory skips directory junctions and symlinks', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'redteam-links-'));
  const outside = await mkdtemp(path.join(os.tmpdir(), 'redteam-outside-'));
  try {
    await writeFile(path.join(outside, 'package.json'), '{}');
    await symlink(outside, path.join(root, 'linked'), process.platform === 'win32' ? 'junction' : 'dir');
    const result = await inventory(root, limits);
    assert.equal(result.files.length, 0);
    assert.equal(result.skipped.symlinks, 1);
  } finally {
    await rm(root, { recursive: true, force: true });
    await rm(outside, { recursive: true, force: true });
  }
});