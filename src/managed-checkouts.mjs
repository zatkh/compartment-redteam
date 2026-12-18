import { execFile } from 'node:child_process';
import { mkdir, lstat, open, readFile, readdir, rm, unlink, writeFile } from 'node:fs/promises';
import { devNull } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { confined, identifier } from './config.mjs';
import { githubRepository } from './target-store.mjs';

const executeGit = promisify(execFile);

export async function initializeStore(root) {
  for (const relative of ['.sandbox', '.sandbox/managed', '.sandbox/empty-hooks', 'bin', 'reports']) {
    await mkdir(await confined(root, relative, true), { recursive: true });
  }
  return { checkouts: path.join(root, 'bin'), state: path.join(root, '.sandbox'), runs: path.join(root, 'reports') };
}

function gitOptions() {
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^GIT_/i.test(key)));
  Object.assign(env, {
    GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : devNull, GIT_TERMINAL_PROMPT: '0',
    GIT_LFS_SKIP_SMUDGE: '1',
  });
  return { env, timeout: 600000, maxBuffer: 64 * 1024 * 1024, windowsHide: true };
}

export function cloneInvocation(repository, destination, hooksDirectory) {
  return {
    command: 'git',
    args: ['-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always', '-c', 'credential.helper=',
      'clone', '--depth', '1', '--no-recurse-submodules', '--no-local', '--template=',
      '-c', `core.hooksPath=${hooksDirectory}`, '-c', 'core.fsmonitor=false',
      '--', githubRepository(repository), destination],
    options: gitOptions(),
  };
}

function repositoryGit(root, directory, execute) {
  const hooks = path.join(root, '.sandbox', 'empty-hooks');
  return async (...args) => (await execute('git', [
    '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always', '-c', 'credential.helper=',
    '-c', `core.hooksPath=${hooks}`, '-c', 'core.fsmonitor=false', '-c', 'core.quotePath=false',
    '-C', directory, ...args,
  ], gitOptions())) ?? { stdout: '' };
}

async function isBinaryFile(root, relative) {
  let handle;
  try { handle = await open(await confined(root, relative), 'r'); } catch { return false; }
  try {
    if (!(await handle.stat()).isFile()) return false;
    const buffer = Buffer.alloc(8000);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    return buffer.subarray(0, bytesRead).includes(0);
  } finally { await handle.close(); }
}

async function binaryInventory(root, id, git) {
  const blockers = [];
  const untrackedBinaries = [];
  const status = (await git('status', '--porcelain=v1', '-z', '--untracked-files=all', '--ignore-submodules=all')).stdout.split('\0');
  for (let index = 0; index < status.length; index++) {
    const entry = status[index];
    if (!entry) continue;
    // Porcelain -z emits the original path of a rename or copy as the following token.
    if (/^[RC]/.test(entry)) index++;
    const name = entry.slice(3);
    if (entry.startsWith('?? ') && await isBinaryFile(root, `bin/${id}/${name}`)) untrackedBinaries.push(name);
    else blockers.push(name);
  }
  const trackedBinaries = [];
  for (const token of (await git('ls-files', '-z', '--eol')).stdout.split('\0')) {
    const tab = token.indexOf('\t');
    if (tab >= 0 && /^i\/-text\s/.test(token)) {
      trackedBinaries.push({ name: token.slice(tab + 1), present: !/\sw\/\s/.test(token.slice(0, tab)) });
    }
  }
  const ignored = (await git('clean', '-ndX')).stdout.split('\n').filter(Boolean).map(line => line.replace(/^Would remove /, ''));
  return { blockers, untrackedBinaries, trackedBinaries, ignored };
}

function sparseExclusion(name) {
  return '!/' + name.replace(/[\\*?[]/g, '\\$&').replace(/ +$/, spaces => spaces.replace(/ /g, '\\ '));
}

async function excludeTrackedBinaries(root, id, git, trackedBinaries) {
  const names = trackedBinaries.map(entry => entry.name).filter(name => !/[\r\n]/.test(name));
  if (!names.length) return;
  await mkdir(await confined(root, `bin/${id}/.git/info`, true), { recursive: true });
  await writeFile(await confined(root, `bin/${id}/.git/info/sparse-checkout`, true), ['/*', ...names.map(sparseExclusion)].join('\n') + '\n');
  await git('config', 'core.sparseCheckout', 'true');
  await git('config', 'core.sparseCheckoutCone', 'false');
  await git('sparse-checkout', 'reapply');
}

function summarizeInventory(id, directory, inventory) {
  const sample = values => values.slice(0, 20);
  const present = inventory.trackedBinaries.filter(entry => entry.present).map(entry => entry.name);
  return {
    id, directory,
    trackedBinaries: present.length, trackedBinarySample: sample(present),
    alreadyExcluded: inventory.trackedBinaries.length - present.length,
    unexcludable: inventory.trackedBinaries.filter(entry => /[\r\n]/.test(entry.name)).length,
    ignoredPaths: inventory.ignored.length, ignoredSample: sample(inventory.ignored),
    untrackedBinaries: inventory.untrackedBinaries.length, untrackedBinarySample: sample(inventory.untrackedBinaries),
    blockers: inventory.blockers.length, blockerSample: sample(inventory.blockers),
  };
}

async function exists(file) {
  try { await lstat(file); return true; } catch (error) { if (error.code === 'ENOENT') return false; throw error; }
}

async function withTargetLock(root, id, action) {
  const file = await confined(root, `.sandbox/${identifier(id)}.lock`, true);
  let handle;
  try { handle = await open(file, 'wx'); } catch (error) {
    if (error.code === 'EEXIST') throw new Error(`Target ${id} is locked by another operation; inspect the lock before retrying`);
    throw error;
  }
  try { return await action(); } finally { await handle.close(); await unlink(file); }
}

export async function managedReceipt(root, id) {
  identifier(id);
  const file = await confined(root, `.sandbox/managed/${id}.json`, true);
  try {
    const record = JSON.parse(await readFile(file, 'utf8'));
    if (record.version !== 1 || record.id !== id || !['cloning', 'ready', 'failed'].includes(record.state)) {
      throw new Error(`Invalid ownership receipt for ${id}`);
    }
    githubRepository(record.repository);
    return record;
  } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}

export async function managedDirectory(root, target) {
  const receipt = await managedReceipt(root, target.id);
  if (!receipt) return null;
  if (receipt.repository.toLowerCase() !== githubRepository(target.repository).toLowerCase()) throw new Error('Checkout ownership does not match registered repository');
  const directory = await confined(root, `bin/${target.id}`, true);
  if (!await exists(directory)) return null;
  if (receipt.state !== 'ready') throw new Error(`Incomplete checkout ${target.id}; preview clean and remove it before retrying`);
  const gitDirectory = await confined(root, `bin/${target.id}/.git`);
  if (!(await lstat(gitDirectory)).isDirectory()) throw new Error('Managed checkout must have its own .git directory');
  return directory;
}

export async function initializeTarget(root, target, { execute = executeGit, refresh = false } = {}) {
  await initializeStore(root);
  identifier(target.id);
  const repository = githubRepository(target.repository);
  return withTargetLock(root, target.id, async () => {
    const existing = await managedDirectory(root, target);
    if (existing) {
      if (refresh) {
        const git = repositoryGit(root, existing, execute);
        const { stdout } = await git('status', '--porcelain', '--untracked-files=all', '--ignore-submodules=all');
        if (stdout.trim()) throw new Error(`Checkout ${target.id} has local edits; preserve them before scanning the latest upstream revision`);
        await git('fetch', '--depth=1', '--no-tags', '--no-recurse-submodules', '--', repository, 'HEAD');
        await git('-c', 'submodule.recurse=false', 'checkout', '--detach', 'FETCH_HEAD');
        if ((await managedReceipt(root, target.id)).binariesExcluded) {
          await excludeTrackedBinaries(root, target.id, git, (await binaryInventory(root, target.id, git)).trackedBinaries);
        }
      }
      return { target: target.id, directory: existing, cloned: false, refreshed: refresh };
    }
    const directory = await confined(root, `bin/${target.id}`, true);
    if (await exists(directory)) throw new Error(`Refusing to overwrite an unowned checkout: ${directory}`);
    const receiptPath = await confined(root, `.sandbox/managed/${target.id}.json`, true);
    const record = { version: 1, id: target.id, repository, state: 'cloning', createdAt: new Date().toISOString() };
    await writeFile(receiptPath, JSON.stringify(record, null, 2) + '\n');
    await mkdir(directory);
    try {
      const invocation = cloneInvocation(repository, directory, path.join(root, '.sandbox', 'empty-hooks'));
      await execute(invocation.command, invocation.args, invocation.options);
      const gitDirectory = await confined(root, `bin/${target.id}/.git`);
      if (!(await lstat(gitDirectory)).isDirectory()) throw new Error('Clone did not create an independent Git checkout');
      record.state = 'ready';
      await writeFile(receiptPath, JSON.stringify(record, null, 2) + '\n');
      return { target: target.id, directory, cloned: true };
    } catch (error) {
      record.state = 'failed';
      await writeFile(receiptPath, JSON.stringify(record, null, 2) + '\n');
      throw new Error(`Clone failed for ${target.id}; no builds were run. Partial files are owned and can be removed with clean. ${error.message}`);
    }
  });
}

async function deepClean(root, ids, yes, execute) {
  const targets = [];
  for (const id of ids) {
    const receipt = await managedReceipt(root, id);
    if (!receipt) throw new Error(`No framework ownership receipt for ${id}; refusing cleanup`);
    const directory = await managedDirectory(root, { id, repository: receipt.repository });
    if (!directory) { targets.push({ id, state: 'missing' }); continue; }
    targets.push(summarizeInventory(id, directory, await binaryInventory(root, id, repositoryGit(root, directory, execute))));
  }
  const blocked = targets.filter(entry => entry.blockers);
  if (yes && blocked.length) {
    throw new Error(`Deep clean refused: ${blocked.map(entry => entry.id).join(', ')} has modified tracked or untracked non-binary files. Preserve them, or delete the clone with clean --yes.`);
  }
  if (yes) {
    for (const entry of targets.filter(item => item.directory)) {
      await withTargetLock(root, entry.id, async () => {
        const git = repositoryGit(root, entry.directory, execute);
        const current = await binaryInventory(root, entry.id, git);
        if (current.blockers.length) throw new Error(`Local edits appeared in ${entry.id}; deep clean stopped`);
        await git('clean', '-ffdX');
        for (const name of current.untrackedBinaries) await rm(await confined(root, `bin/${entry.id}/${name}`), { force: true });
        await excludeTrackedBinaries(root, entry.id, git, current.trackedBinaries);
        const receipt = await managedReceipt(root, entry.id);
        await writeFile(await confined(root, `.sandbox/managed/${entry.id}.json`), JSON.stringify({ ...receipt, binariesExcluded: true }, null, 2) + '\n');
        entry.after = summarizeInventory(entry.id, entry.directory, await binaryInventory(root, entry.id, git));
      });
    }
  }
  return { dryRun: !yes, deep: true, targets,
    warning: 'Deletes ignored build outputs and caches, untracked binary files and tracked binary files from managed clones. Source and Git history are kept; excluded tracked binaries stay absent after refresh. Packed Git objects are not rewritten.' };
}

export async function cleanManaged(root, selector = 'all', { yes = false, deep = false, execute = executeGit } = {}) {
  const receiptDirectory = await confined(root, '.sandbox/managed', true);
  const ids = selector === 'all'
    ? (await exists(receiptDirectory) ? (await readdir(receiptDirectory)).filter(name => name.endsWith('.json')).map(name => name.slice(0, -5)) : [])
    : [identifier(selector)];
  if (deep) return deepClean(root, ids, yes, execute);
  const removals = [];
  for (const id of ids) {
    const receipt = await managedReceipt(root, id);
    if (!receipt) throw new Error(`No framework ownership receipt for ${id}; refusing cleanup`);
    const directory = await confined(root, `bin/${id}`, true);
    removals.push({ id, directory, repository: receipt.repository });
  }
  if (yes) {
    for (const removal of removals) {
      await withTargetLock(root, removal.id, async () => {
        const receipt = await managedReceipt(root, removal.id);
        if (!receipt || receipt.repository !== removal.repository) throw new Error('Ownership changed during cleanup');
        const directory = await confined(root, `bin/${removal.id}`, true);
        await rm(directory, { recursive: true, force: true, maxRetries: 3 });
        await unlink(await confined(root, `.sandbox/managed/${removal.id}.json`));
      });
    }
  }
  return { dryRun: !yes, removals, warning: 'Removes entire managed clones, including source, binaries, caches and local edits. Registrations, reports and sibling repositories are preserved.' };
}