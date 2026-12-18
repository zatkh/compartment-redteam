import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import test from 'node:test';
import { cleanManaged, cloneInvocation, initializeStore, initializeTarget, managedDirectory } from '../src/managed-checkouts.mjs';

const run = promisify(execFile);
const target = { id: 'fixture', repository: 'https://github.com/example/fixture' };

async function fixture(context) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'sandbox-managed-'));
  context.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

async function fakeClone(command, args) {
  assert.equal(command, 'git');
  await mkdir(path.join(args.at(-1), '.git'));
  await writeFile(path.join(args.at(-1), 'binary.exe'), 'synthetic artifact');
}

test('clone invocation restricts transport, templates, hooks, prompts and inherited Git config', () => {
  const invocation = cloneInvocation(target.repository, '/destination', '/empty-hooks');
  assert.ok(invocation.args.includes('protocol.allow=never'));
  assert.ok(invocation.args.includes('--template='));
  assert.ok(invocation.args.includes('--no-recurse-submodules'));
  assert.ok(invocation.args.includes('core.fsmonitor=false'));
  assert.equal(invocation.options.env.GIT_CONFIG_GLOBAL, process.platform === 'win32' ? 'NUL' : os.devNull);
  assert.equal(invocation.options.env.GIT_TERMINAL_PROMPT, '0');
  assert.equal(invocation.options.env.GIT_CONFIG_COUNT, undefined);
  assert.equal(invocation.options.timeout, 600000);
});

test('init is idempotent and cleanup previews then removes only owned clones', async context => {
  const root = await fixture(context);
  const first = await initializeTarget(root, target, { execute: fakeClone });
  assert.equal(first.cloned, true);
  const second = await initializeTarget(root, target, { execute: () => { throw new Error('must not reclone'); } });
  assert.equal(second.cloned, false);
  assert.equal(first.directory, path.join(root, 'bin', 'fixture'));
  await writeFile(path.join(root, 'reports', 'keep.txt'), 'report');
  await writeFile(path.join(root, '.sandbox', 'targets.json'), '[]');
  await mkdir(path.join(root, 'bin', 'unowned'));
  const preview = await cleanManaged(root);
  assert.equal(preview.dryRun, true);
  assert.deepEqual(preview.removals.map(entry => entry.id), ['fixture']);
  await access(path.join(first.directory, 'binary.exe'));
  await cleanManaged(root, 'fixture', { yes: true });
  await assert.rejects(access(first.directory), { code: 'ENOENT' });
  await access(path.join(root, 'reports', 'keep.txt'));
  await access(path.join(root, '.sandbox', 'targets.json'));
  await access(path.join(root, 'bin', 'unowned'));
  await assert.rejects(cleanManaged(root, 'unowned', { yes: true }), /ownership/);
  assert.equal((await initializeTarget(root, target, { execute: fakeClone })).cloned, true);
});

test('unowned directories are never adopted or overwritten', async context => {
  const root = await fixture(context);
  await initializeStore(root);
  await mkdir(path.join(root, 'bin', 'fixture'));
  await assert.rejects(initializeTarget(root, target, { execute: fakeClone }), /unowned/);
});

test('failed clones retain a receipt for explicit cleanup', async context => {
  const root = await fixture(context);
  await assert.rejects(initializeTarget(root, target, { execute: async () => { throw new Error('fixture network failure'); } }), /Clone failed/);
  await assert.rejects(initializeTarget(root, target, { execute: fakeClone }), /Incomplete/);
  assert.equal(JSON.parse(await readFile(path.join(root, '.sandbox', 'managed', 'fixture.json'), 'utf8')).state, 'failed');
  await cleanManaged(root, 'fixture', { yes: true });
});

test('cleanup rejects checkout junctions and does not follow nested junctions', async context => {
  const root = await fixture(context);
  const outside = await fixture(context);
  await writeFile(path.join(outside, 'keep.txt'), 'do not delete');
  const initialized = await initializeTarget(root, target, { execute: fakeClone });
  await symlink(outside, path.join(initialized.directory, 'linked'), process.platform === 'win32' ? 'junction' : 'dir');
  await cleanManaged(root, 'fixture', { yes: true });
  await access(path.join(outside, 'keep.txt'));
  await initializeTarget(root, target, { execute: fakeClone });
  await rm(initialized.directory, { recursive: true });
  await symlink(outside, initialized.directory, process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(cleanManaged(root, 'fixture', { yes: true }), /Symlink or junction/);
  await access(path.join(outside, 'keep.txt'));
});

test('managed cloning works with real Git against an offline fixture repository', async context => {
  const root = await fixture(context);
  const source = await fixture(context);
  const git = (...args) => run('git', ['-C', source, ...args]);
  await git('init');
  await writeFile(path.join(source, 'Cargo.toml'), '[package]\nname="fixture"\n');
  await git('add', 'Cargo.toml');
  await git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-m', 'fixture');
  const execute = (command, args, options) => {
    const redirected = args.map(value => value === target.repository ? source : value);
    return run(command, ['-c', 'protocol.file.allow=always', ...redirected], options);
  };
  const result = await initializeTarget(root, target, { execute });
  assert.equal(await readFile(path.join(result.directory, 'Cargo.toml'), 'utf8'), '[package]\nname="fixture"\n');
  assert.equal(await managedDirectory(root, target), result.directory);
  const { stdout } = await run('git', ['-C', result.directory, 'rev-parse', '--is-shallow-repository']);
  assert.equal(stdout.trim(), 'true');
  await writeFile(path.join(source, 'Cargo.toml'), '[package]\nname="updated-fixture"\n');
  await git('add', 'Cargo.toml');
  await git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-m', 'upstream update');
  const refreshed = await initializeTarget(root, target, { execute, refresh: true });
  assert.equal(refreshed.refreshed, true);
  assert.equal(await readFile(path.join(result.directory, 'Cargo.toml'), 'utf8'), '[package]\nname="updated-fixture"\n');
  const upstream = await git('rev-parse', 'HEAD');
  const current = await run('git', ['-C', result.directory, 'rev-parse', 'HEAD']);
  assert.equal(current.stdout, upstream.stdout);
  await writeFile(path.join(result.directory, 'local.txt'), 'preserve local edits');
  await assert.rejects(initializeTarget(root, target, { execute, refresh: true }), /local edits/);
  assert.equal(await readFile(path.join(result.directory, 'local.txt'), 'utf8'), 'preserve local edits');
});

test('deep clean removes build outputs and binaries, keeps source, and keeps binaries out after refresh', async context => {
  const root = await fixture(context);
  const source = await fixture(context);
  const git = (...args) => run('git', ['-C', source, ...args]);
  const commit = message => git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-m', message);
  await git('init');
  await writeFile(path.join(source, 'main.rs'), 'fn main() {}\n');
  await writeFile(path.join(source, '.gitignore'), 'target/\n');
  await writeFile(path.join(source, 'tool.exe'), Buffer.from([0x4d, 0x5a, 0, 1, 2]));
  await git('add', '.');
  await commit('fixture');
  const execute = (command, args, options) => run(command, ['-c', 'protocol.file.allow=always', ...args.map(value => value === target.repository ? source : value)], options);
  const { directory } = await initializeTarget(root, target, { execute });
  await mkdir(path.join(directory, 'target', 'debug'), { recursive: true });
  await writeFile(path.join(directory, 'target', 'debug', 'app.o'), Buffer.from([0, 1, 2]));
  await writeFile(path.join(directory, 'download.bin'), Buffer.from([0, 9]));
  await writeFile(path.join(directory, 'notes.txt'), 'local note');

  const preview = await cleanManaged(root, 'fixture', { deep: true, execute });
  assert.equal(preview.dryRun, true);
  assert.deepEqual(preview.targets[0].trackedBinarySample, ['tool.exe']);
  assert.deepEqual(preview.targets[0].ignoredSample, ['target/']);
  assert.deepEqual(preview.targets[0].untrackedBinarySample, ['download.bin']);
  assert.deepEqual(preview.targets[0].blockerSample, ['notes.txt']);
  await access(path.join(directory, 'tool.exe'));
  await assert.rejects(cleanManaged(root, 'fixture', { deep: true, yes: true, execute }), /Deep clean refused/);
  await access(path.join(directory, 'notes.txt'));

  await rm(path.join(directory, 'notes.txt'));
  const cleaned = await cleanManaged(root, 'fixture', { deep: true, yes: true, execute });
  assert.equal(cleaned.targets[0].after.trackedBinaries, 0);
  assert.equal(cleaned.targets[0].after.ignoredPaths, 0);
  for (const removed of ['tool.exe', 'download.bin', 'target']) await assert.rejects(access(path.join(directory, removed)), { code: 'ENOENT' });
  assert.equal(await readFile(path.join(directory, 'main.rs'), 'utf8'), 'fn main() {}\n');
  assert.equal((await run('git', ['-C', directory, 'status', '--porcelain'])).stdout, '');
  assert.equal(JSON.parse(await readFile(path.join(root, '.sandbox', 'managed', 'fixture.json'), 'utf8')).binariesExcluded, true);

  await writeFile(path.join(source, 'main.rs'), 'fn main() { updated(); }\n');
  await writeFile(path.join(source, 'tool.exe'), Buffer.from([0x4d, 0x5a, 0, 9]));
  await writeFile(path.join(source, 'new.dll'), Buffer.from([0x4d, 0x5a, 0, 3]));
  await git('add', '.');
  await commit('upstream update');
  await initializeTarget(root, target, { execute, refresh: true });
  assert.equal(await readFile(path.join(directory, 'main.rs'), 'utf8'), 'fn main() { updated(); }\n');
  for (const removed of ['tool.exe', 'new.dll']) await assert.rejects(access(path.join(directory, removed)), { code: 'ENOENT' });
  assert.equal((await run('git', ['-C', directory, 'status', '--porcelain'])).stdout, '');
  await assert.rejects(cleanManaged(root, 'unowned', { deep: true, yes: true, execute }), /ownership receipt/);
});

test('an ownership receipt exists before the clone directory, so an interrupted clone stays cleanable', async context => {
  const root = await fixture(context);
  await assert.rejects(initializeTarget(root, target, { execute: async () => {
    await access(path.join(root, '.sandbox', 'managed', 'fixture.json'));
    throw new Error('interrupted');
  } }), /Clone failed/);
  await cleanManaged(root, 'fixture', { yes: true });
  await assert.rejects(access(path.join(root, '.sandbox', 'managed', 'fixture.json')), { code: 'ENOENT' });
});