import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { checkRepository, frontmatter, localLinks, parseCatalog } from '../src/repo-check.mjs';

test('frontmatter reads quoted and bare fields', () => {
  const fields = frontmatter('---\nname: x\ndescription: "a: b"\nuser-invocable: false\n---\nbody');
  assert.deepEqual(fields, { name: 'x', description: 'a: b', 'user-invocable': 'false' });
  assert.equal(frontmatter('no header'), null);
});

test('localLinks skips external links, anchors and fenced code', () => {
  const text = '[a](x.md#s) [b](https://e.com) [c](#top) [d](My%20File.md)\n```\n[e](ignored.md)\n```';
  assert.deepEqual(localLinks(text), ['x.md', 'My File.md']);
});

test('parseCatalog extracts target rows and rejects malformed ones', () => {
  const table = '## Targets\n\n| T | C | S | P | R | K |\n|---|---|---|---|---|---|\n| [gvisor](../../gvisor) | userspace-kernel | uk | [gvisor.md](gvisor.md) | `x` | `gvisor` |\n\n## Next\n';
  assert.deepEqual(parseCatalog(table), [{ name: 'gvisor', directory: 'gvisor', isolationClass: 'userspace-kernel', profile: 'gvisor.md', kbProduct: 'gvisor' }]);
  assert.throws(() => parseCatalog(table.replace('[gvisor.md](gvisor.md)', 'none')));
});

test('validation works without sibling clones and never scans managed target documentation', async context => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'sandbox-validate-'));
  context.after(() => rm(root, { recursive: true, force: true }));
  for (const directory of ['targets', '.github/agents', '.github/skills', 'checkouts/untrusted', 'bin/untrusted', 'reports', '.sandbox']) {
    await mkdir(path.join(root, directory), { recursive: true });
  }
  await writeFile(path.join(root, 'targets', 'repositories.json'), '[]');
  await writeFile(path.join(root, 'targets', 'catalog.md'), '## Targets\n');
  await writeFile(path.join(root, 'compartment-redteam.code-workspace'), '{"folders":[]}');
  await writeFile(path.join(root, 'README.md'), '[optional sibling](../missing-target/README.md)');
  await writeFile(path.join(root, 'checkouts', 'untrusted', 'README.md'), '[broken target link](missing.md)');
  await writeFile(path.join(root, 'bin', 'untrusted', 'README.md'), '[broken clone link](missing.md)');
  await writeFile(path.join(root, 'reports', 'report.md'), '[private evidence](missing.md)');
  const result = await checkRepository(root);
  assert.deepEqual(result.problems, []);
  assert.equal(result.externalLinks, 1);
  await writeFile(path.join(root, 'README.md'), '[internal missing](missing.md)');
  assert.match((await checkRepository(root)).problems[0], /broken link/);
});
