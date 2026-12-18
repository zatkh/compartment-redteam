import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { addTarget, githubRepository, loadTargets, resolveTarget, targetId } from '../src/target-store.mjs';

async function fixture(context) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'sandbox-targets-'));
  context.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, 'targets'));
  await writeFile(path.join(root, 'targets', 'repositories.json'), JSON.stringify([
    { id: 'openshell', name: 'OpenShell', repository: 'https://github.com/NVIDIA/OpenShell' },
  ]));
  return root;
}

test('repository input accepts GitHub links and owner/repo without guessing names', () => {
  assert.equal(githubRepository('example/sandbox.git'), 'https://github.com/example/sandbox');
  assert.equal(githubRepository('https://github.com/example/sandbox/'), 'https://github.com/example/sandbox');
  assert.equal(targetId('123owner/sandbox'), 'repo-123owner-sandbox');
  for (const input of ['unknown', '../repo', 'file:///tmp/repo', 'https://token@github.com/org/repo',
    'https://github.com/org/repo?x=1', 'https://evil.invalid/org/repo', 'https://github.com/org/../repo', 'org/repo#main']) {
    assert.throws(() => githubRepository(input));
  }
});

test('known names resolve case-insensitively and registration is idempotent', async context => {
  const root = await fixture(context);
  assert.equal((await resolveTarget(root, 'OPENSHELL')).id, 'openshell');
  await assert.rejects(resolveTarget(root, 'unknown'), /Unknown sandbox/);
  const added = await addTarget(root, 'example/new-sandbox');
  assert.equal(added.id, 'example-new-sandbox');
  assert.equal(added.profile, null);
  assert.equal((await resolveTarget(root, 'new-sandbox')).id, added.id);
  assert.deepEqual(await addTarget(root, 'https://github.com/example/new-sandbox.git'), added);
  assert.equal((await loadTargets(root)).targets.length, 2);
  assert.equal(JSON.parse(await readFile(path.join(root, '.sandbox', 'targets.json'), 'utf8')).length, 1);
});

test('registration rejects slug collisions rather than replacing another target', async context => {
  const root = await fixture(context);
  await addTarget(root, 'example/a.b');
  await assert.rejects(addTarget(root, 'example/a-b'), /collision/);
});

test('duplicate repository short names require an explicit owner', async context => {
  const root = await fixture(context);
  await addTarget(root, 'first/sandbox');
  await addTarget(root, 'second/sandbox');
  await assert.rejects(resolveTarget(root, 'sandbox'), /Ambiguous/);
  assert.equal((await resolveTarget(root, 'first/sandbox')).id, 'first-sandbox');
});