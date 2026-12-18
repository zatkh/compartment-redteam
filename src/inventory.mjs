import { lstat, readdir, open } from 'node:fs/promises';
import path from 'node:path';
import { digest } from './config.mjs';

const excluded = new Set(['.git', 'node_modules', 'target', '.venv', 'vendor']);
const manifests = /^(Cargo\.(toml|lock)|go\.(mod|sum|work)|package(-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|pyproject\.toml|uv\.lock|requirements.*\.txt|Dockerfile.*|.*\.proto|.*\.wit|.*openapi.*\.(yaml|yml|json))$/i;

export async function inventory(root, policy) {
  const files = [];
  const skipped = { symlinks: 0, directories: 0, oversized: 0, special: 0 };
  let visited = 0;
  let truncated = false;
  async function walk(directory, prefix = '') {
    const entries = await readdir(directory, { withFileTypes: true });
    entries.sort((left, right) => left.name.localeCompare(right.name));
    for (const entry of entries) {
      if (++visited > policy.maxFiles) { truncated = true; return; }
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      const absolute = path.join(directory, entry.name);
      const info = await lstat(absolute);
      if (info.isSymbolicLink()) { skipped.symlinks++; continue; }
      if (info.isDirectory()) {
        if (excluded.has(entry.name)) { skipped.directories++; continue; }
        await walk(absolute, relative);
        if (truncated) return;
      } else if (info.isFile()) {
        if (info.size > policy.maxFileBytes) { skipped.oversized++; continue; }
        if (!manifests.test(entry.name)) continue;
        const handle = await open(absolute, 'r');
        try {
          const buffer = Buffer.alloc(policy.maxFileBytes + 1);
          const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
          if (bytesRead > policy.maxFileBytes) { skipped.oversized++; continue; }
          files.push({ path: relative, bytes: bytesRead, sha256: digest(buffer.subarray(0, bytesRead)) });
        } finally { await handle.close(); }
      } else { skipped.special++; }
    }
  }
  await walk(root);
  return { executionType: 'source-only', verdict: 'not-tested', files, skipped, visited, truncated,
    limitations: ['Manifest hashes are not a dependency graph or vulnerability assessment.',
      'Excluded directories and oversized files require separate coverage.',
      'Use an offline immutable checkout. Concurrent filesystem mutation is outside this runner containment model.'] };
}