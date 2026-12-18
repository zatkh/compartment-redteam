import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const run = promisify(execFile);

export async function gitMetadata(directory, limits) {
  const options = { timeout: limits.timeoutSeconds * 1000, maxBuffer: limits.maxOutputBytes };
  const prefix = ['--no-optional-locks', '-c', 'core.fsmonitor=false', '-C', directory];
  const query = async args => (await run('git', [...prefix, ...args], options)).stdout.trim();
  return {
    head: await query(['rev-parse', 'HEAD']),
    shallow: (await query(['rev-parse', '--is-shallow-repository'])) === 'true',
    dirtyPaths: (await query(['status', '--porcelain', '--ignore-submodules=all'])).split('\n').filter(Boolean),
    limitations: ['Submodule worktrees are not inspected; record their revisions and modifications separately.'],
  };
}