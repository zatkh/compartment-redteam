import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import test from 'node:test';
import { gitMetadata } from '../src/git-metadata.mjs';

const run = promisify(execFile);

test('baseline disables configured fsmonitor hooks and retains dirty paths', async context => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'redteam-git-'));
  context.after(() => rm(directory, { recursive: true, force: true }));
  const git = (...args) => run('git', ['-C', directory, ...args]);
  await git('init');
  await writeFile(path.join(directory, 'tracked.txt'), 'original');
  await git('add', 'tracked.txt');
  await git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-m', 'fixture');
  const hook = path.join(directory, '.git', 'monitor');
  await writeFile(hook, '#!/bin/sh\nprintf marker > fsmonitor-ran\nprintf "token\\0"\n', { mode: 0o755 });
  await git('config', 'core.fsmonitor', '"' + hook.replaceAll('\\', '/') + '"');
  await git('status', '--porcelain');
  await access(path.join(directory, 'fsmonitor-ran'));
  await rm(path.join(directory, 'fsmonitor-ran'));
  await writeFile(path.join(directory, 'tracked.txt'), 'modified');
  const result = await gitMetadata(directory, { timeoutSeconds: 10, maxOutputBytes: 1024 * 1024 });
  await assert.rejects(access(path.join(directory, 'fsmonitor-ran')), { code: 'ENOENT' });
  assert.match(result.head, /^[a-f0-9]{40}$/);
  assert.equal(result.shallow, false);
  assert.ok(result.dirtyPaths.some(entry => entry.endsWith('tracked.txt')));
  assert.match(result.limitations[0], /Submodule/);
});