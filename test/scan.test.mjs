import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import test from 'node:test';
import { prepareScan } from '../src/scan.mjs';
import { validateCases } from '../src/case-check.mjs';

test('scan registers a new sandbox, clones, baselines and prepares an honest source investigation', async context => {
  const run = promisify(execFile);
  const root = await mkdtemp(path.join(os.tmpdir(), 'sandbox-scan-'));
  context.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, 'targets'));
  await mkdir(path.join(root, 'templates'));
  await writeFile(path.join(root, 'targets', 'repositories.json'), '[]');
  await writeFile(path.join(root, 'targets', 'catalog.md'), '## Targets\n');
  for (const name of ['cases.template.json', 'report.template.md']) {
    await writeFile(path.join(root, 'templates', name), await readFile(new URL(`../templates/${name}`, import.meta.url)));
  }
  const execute = async (command, args) => {
    const directory = args.at(-1);
    await run('git', ['init', directory]);
    await writeFile(path.join(directory, 'package.json'), '{"name":"synthetic-sandbox"}');
    await run('git', ['-C', directory, 'add', 'package.json']);
    await run('git', ['-C', directory, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-m', 'fixture']);
  };
  const result = await prepareScan(root, 'example/new-sandbox', { timeoutSeconds: 10, maxOutputBytes: 1024 * 1024, maxFiles: 50, maxFileBytes: 1024 }, { execute });
  assert.equal(result.status, 'prepared');
  assert.equal(result.checkout, path.join(root, 'bin', 'example-new-sandbox'));
  assert.equal(path.dirname(result.runDirectory), path.join(root, 'reports'));
  const ledger = JSON.parse(await readFile(path.join(result.runDirectory, 'ledger.json'), 'utf8'));
  assert.equal(ledger.targets[0].status, 'queued');
  assert.equal(ledger.targets[0].profile, null);
  assert.equal(ledger.targets[0].baseline.inventory.files[0].path, 'package.json');
  assert.equal(ledger.runtime_approved, false);
  const cases = JSON.parse(await readFile(path.join(result.runDirectory, 'example-new-sandbox', 'cases.json'), 'utf8'));
  assert.equal(cases.target, 'example/new-sandbox');
  assert.match(cases.baseline.commit, /^[a-f0-9]{40}$/);
  assert.ok(validateCases(cases).length > 0);
  assert.match(await readFile(result.brief, 'utf8'), /No maintained profile/);
  assert.match(await readFile(result.brief, 'utf8'), /Do not stop at this brief/);
  const workspace = JSON.parse(await readFile(result.workspace, 'utf8'));
  assert.equal(workspace.folders[1].path, result.checkout);
});