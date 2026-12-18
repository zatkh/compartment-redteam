import { createHash } from 'node:crypto';
import { readFile, lstat, realpath } from 'node:fs/promises';
import path from 'node:path';

export function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function identifier(value) {
  if (typeof value !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/.test(value)) {
    throw new Error(`Invalid identifier: ${value}`);
  }
  return value;
}

export function revision(value) {
  if (typeof value !== 'string' || !/^[a-f0-9]{40}$/.test(value)) {
    throw new Error('A full lowercase 40-character commit SHA is required');
  }
  return value;
}

export function repositoryUrl(value) {
  const parsed = new URL(value);
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.search || parsed.hash || parsed.port ||
      !/^[a-z0-9.-]+$/i.test(parsed.hostname) || !/^\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\.git)?$/.test(parsed.pathname)) {
    throw new Error('Repository must be a credential-free HTTPS owner/repository URL');
  }
  return parsed.href.replace(/\.git$/, '');
}

export function inside(root, relative) {
  if (typeof relative !== 'string' || !relative || relative.includes('\\') || relative.includes(':') ||
      relative.split('/').some(part => part === '..' || part === '' || part === '.')) {
    throw new Error(`Unsafe relative path: ${relative}`);
  }
  const result = path.resolve(root, relative);
  if (!result.startsWith(`${path.resolve(root)}${path.sep}`)) throw new Error('Path escapes root');
  return result;
}

export async function confined(root, relative, allowMissing = false) {
  const result = inside(root, relative);
  const canonicalRoot = await realpath(root);
  let current = root;
  for (const component of relative.split('/')) {
    current = path.join(current, component);
    try {
      const info = await lstat(current);
      if (info.isSymbolicLink()) throw new Error(`Symlink or junction is forbidden: ${current}`);
      const canonical = await realpath(current);
      if (!canonical.startsWith(`${canonicalRoot}${path.sep}`)) throw new Error('Resolved path escapes root');
    } catch (error) {
      if (allowMissing && error.code === 'ENOENT') return result;
      throw error;
    }
  }
  return result;
}

export async function json(file) {
  return JSON.parse(await readFile(file, 'utf8'));
}

export function validateTarget(target) {
  identifier(target.id);
  repositoryUrl(target.repository);
  if (!Array.isArray(target.families) || !target.families.length || target.families.some(item => typeof item !== 'string')) {
    throw new Error(`Target ${target.id} requires boundary families`);
  }
  if (typeof target.profile !== 'string') throw new Error('Target profile is required');
  inside('/profiles', target.profile);
  return target;
}

export function validateScanner(scanner) {
  identifier(scanner.id);
  if (!['builtin', 'external'].includes(scanner.kind)) throw new Error('Unknown scanner kind');
  if (scanner.mode !== 'source') throw new Error('Runtime scanners require an independent disposable-lab adapter; unsupported');
  if (typeof scanner.network !== 'boolean') throw new Error('Scanner network declaration is required');
  if (scanner.kind === 'builtin' && scanner.id !== 'source-inventory') throw new Error('Unknown builtin scanner');
  if (scanner.kind === 'external') {
    if (typeof scanner.command !== 'string' || !/^[A-Za-z0-9_.+-]+$/.test(scanner.command) ||
        /\.(cmd|bat|ps1)$/i.test(scanner.command)) throw new Error('Scanner must name a native executable, not a shell script');
    if (!Array.isArray(scanner.args) || scanner.args.some(arg => typeof arg !== 'string')) throw new Error('Scanner args must be strings');
    for (const arg of scanner.args) {
      for (const match of arg.matchAll(/\{([^}]+)\}/g)) {
        if (!['target', 'artifact', 'root'].includes(match[1])) throw new Error(`Unknown scanner placeholder: ${match[1]}`);
      }
    }
    if (typeof scanner.version !== 'string' || !scanner.version.trim()) throw new Error('Declare the reviewed scanner version');
    if (!Array.isArray(scanner.platforms) || !scanner.platforms.length || scanner.platforms.some(value => !['linux', 'darwin', 'win32'].includes(value))) {
      throw new Error('Scanner platforms are required');
    }
  }
  return scanner;
}

export function validatePolicy(policy) {
  identifier(policy.id);
  if (policy.mode !== 'source') throw new Error('Only source policies are executable');
  for (const key of ['scanners', 'allowedHosts', 'families']) {
    if (!Array.isArray(policy[key]) || !policy[key].length || policy[key].some(item => typeof item !== 'string')) throw new Error(`Policy ${key} is required`);
  }
  for (const scanner of policy.scanners) identifier(scanner);
  for (const key of ['timeoutSeconds', 'maxOutputBytes', 'maxFiles', 'maxFileBytes']) {
    if (!Number.isSafeInteger(policy[key]) || policy[key] <= 0) throw new Error(`Policy ${key} must be a positive integer`);
  }
  if (policy.timeoutSeconds > 3600 || policy.maxOutputBytes > 64 * 1024 * 1024) throw new Error('Policy exceeds runner safety ceiling');
  if (typeof policy.allowExternal !== 'boolean' || typeof policy.allowNetwork !== 'boolean') throw new Error('Policy permissions must be booleans');
  return policy;
}