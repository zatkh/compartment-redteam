import { mkdir, open, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { confined, identifier } from './config.mjs';

export function githubRepository(value) {
  if (typeof value !== 'string') throw new Error('Provide a sandbox name, owner/repo or GitHub HTTPS URL');
  const input = value.startsWith('https://') ? value : `https://github.com/${value}`;
  const match = /^https:\/\/github\.com\/([A-Za-z0-9][A-Za-z0-9-]*)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/.exec(input);
  if (!match || ['.', '..'].includes(match[2])) throw new Error('Use https://github.com/owner/repo or owner/repo, without credentials, query or fragment');
  return `https://github.com/${match[1]}/${match[2]}`;
}

export function targetId(repository) {
  const parts = githubRepository(repository).split('/').slice(-2);
  const slug = parts.join('-').toLowerCase().replace(/[^a-z0-9-]/g, '-');
  return identifier((/^[a-z]/.test(slug) ? slug : `repo-${slug}`).slice(0, 64));
}

export async function loadTargets(root) {
  const builtins = JSON.parse(await readFile(path.join(root, 'targets', 'repositories.json'), 'utf8'));
  let local = [];
  try {
    local = JSON.parse(await readFile(await confined(root, '.sandbox/targets.json', true), 'utf8'));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  if (!Array.isArray(builtins) || !Array.isArray(local)) throw new Error('Target registries must be arrays');
  const targets = [];
  for (const entry of [...builtins, ...local]) {
    identifier(entry.id);
    if (typeof entry.name !== 'string' || !entry.name.trim()) throw new Error('Target name is required');
    const repository = githubRepository(entry.repository);
    if (targets.some(target => target.id === entry.id || target.name.toLowerCase() === entry.name.toLowerCase()
      || target.repository.toLowerCase() === repository.toLowerCase())) throw new Error(`Duplicate registered target: ${entry.id}`);
    targets.push({ ...entry, repository });
  }
  return { targets, local };
}

export async function resolveTarget(root, selector) {
  const { targets } = await loadTargets(root);
  const match = targets.find(target => [target.id, target.name].some(value => value.toLowerCase() === selector.toLowerCase()));
  if (match) return match;
  const shortNames = targets.filter(target => target.repository.split('/').at(-1).toLowerCase() === selector.toLowerCase());
  if (shortNames.length === 1) return shortNames[0];
  if (shortNames.length > 1) throw new Error(`Ambiguous sandbox name: ${selector}. Use owner/repo or a registered id.`);
  if (!selector.includes('/')) throw new Error(`Unknown sandbox: ${selector}. Use owner/repo or a GitHub URL to add it.`);
  const repository = githubRepository(selector);
  return targets.find(target => target.repository.toLowerCase() === repository.toLowerCase())
    ?? { id: targetId(repository), name: repository.split('/').slice(-2).join('/'), repository, isolationClass: 'unclassified', profile: null, kbProduct: null };
}

export async function addTarget(root, selector) {
  const target = await resolveTarget(root, selector);
  const { targets } = await loadTargets(root);
  if (targets.some(entry => entry.repository.toLowerCase() === target.repository.toLowerCase())) return target;
  if (targets.some(entry => entry.id === target.id)) throw new Error(`Target id collision: ${target.id}`);
  const directory = await confined(root, '.sandbox', true);
  await mkdir(directory, { recursive: true });
  const lockPath = await confined(root, '.sandbox/targets.lock', true);
  const lock = await open(lockPath, 'wx');
  try {
    const current = await loadTargets(root);
    if (current.targets.some(entry => entry.id === target.id)) throw new Error('Target registry changed; retry registration');
    const temporary = await confined(root, '.sandbox/targets.json.tmp', true);
    await writeFile(temporary, JSON.stringify([...current.local, target], null, 2) + '\n');
    await rename(temporary, await confined(root, '.sandbox/targets.json', true));
  } finally {
    await lock.close();
    await unlink(lockPath);
  }
  return target;
}