import { readFile, readdir, access } from 'node:fs/promises';
import path from 'node:path';
import { loadTargets } from './target-store.mjs';

const linkPattern = /\]\(([^)\s]+)\)/g;

export function frontmatter(text) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---/.exec(text);
  if (!match) return null;
  const fields = {};
  for (const line of match[1].split(/\r?\n/)) {
    const pair = /^([A-Za-z-]+):\s*(.*)$/.exec(line);
    if (pair) fields[pair[1]] = pair[2].replace(/^"(.*)"$/, '$1');
  }
  return fields;
}

export function localLinks(markdown) {
  const links = [];
  const withoutFences = markdown.replace(/```[\s\S]*?```/g, '');
  for (const match of withoutFences.matchAll(linkPattern)) {
    const target = match[1];
    if (/^(https?:|mailto:|#)/.test(target)) continue;
    links.push(decodeURIComponent(target.split('#')[0]));
  }
  return links;
}

export function parseCatalog(markdown) {
  const section = markdown.split(/^## Targets\s*$/m)[1]?.split(/^## /m)[0] ?? '';
  const rows = [];
  for (const line of section.split(/\r?\n/)) {
    const cells = line.split('|').map(cell => cell.trim());
    if (cells.length < 6 || !cells[1].startsWith('[')) continue;
    const target = /^\[([^\]]+)\]\(\.\.\/\.\.\/([^)]+)\)$/.exec(cells[1]);
    const profile = /\[[^\]]+\]\(([^)]+\.md)\)/.exec(cells[4]);
    if (!target || !profile) throw new Error(`Malformed catalog row: ${line}`);
    const kbProduct = /^`([a-z0-9][a-z0-9._-]*)`$/.exec(cells[6] ?? '')?.[1] ?? null;
    rows.push({ name: target[1], directory: target[2], isolationClass: cells[2], profile: profile[1], kbProduct });
  }
  return rows;
}

async function exists(file) {
  try { await access(file); return true; } catch { return false; }
}

async function markdownFiles(directory) {
  const found = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (['.git', 'node_modules', 'runs', 'checkouts', 'bin', 'reports', '.sandbox'].includes(entry.name)) continue;
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) found.push(...await markdownFiles(full));
    else if (entry.name.endsWith('.md')) found.push(full);
  }
  return found;
}

export async function checkRepository(root) {
  const problems = [];
  let linkCount = 0;
  let externalLinks = 0;
  for (const file of await markdownFiles(root)) {
    const text = await readFile(file, 'utf8');
    for (const link of localLinks(text)) {
      const destination = path.resolve(path.dirname(file), link);
      const relative = path.relative(root, destination);
      if (relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
        externalLinks++;
        continue;
      }
      linkCount++;
      if (!await exists(destination)) {
        problems.push(`${path.relative(root, file)}: broken link ${link}`);
      }
    }
  }

  const agentsDir = path.join(root, '.github', 'agents');
  for (const name of await readdir(agentsDir)) {
    const fields = frontmatter(await readFile(path.join(agentsDir, name), 'utf8'));
    if (!fields?.name || !fields.description) problems.push(`agent ${name}: missing name or description`);
    if (fields?.['disable-model-invocation'] !== 'true') problems.push(`agent ${name}: must not be model-invocable`);
  }

  const skillsDir = path.join(root, '.github', 'skills');
  const skills = (await readdir(skillsDir)).filter(name => !name.startsWith('_'));
  for (const skill of skills) {
    const fields = frontmatter(await readFile(path.join(skillsDir, skill, 'SKILL.md'), 'utf8'));
    if (fields?.name !== skill) problems.push(`skill ${skill}: frontmatter name must match directory`);
    if (!fields?.description) problems.push(`skill ${skill}: missing description`);
    if (fields?.['user-invocable'] !== 'false') problems.push(`skill ${skill}: must not be user-invocable`);
  }

  const catalog = parseCatalog(await readFile(path.join(root, 'targets', 'catalog.md'), 'utf8'));
  const registered = (await loadTargets(root)).targets;
  const workspace = JSON.parse(await readFile(path.join(root, 'compartment-redteam.code-workspace'), 'utf8'));
  const workspaceDirs = new Set(workspace.folders.map(folder => path.basename(folder.path)));
  for (const row of catalog) {
    if (!registered.some(target => target.name.toLowerCase() === row.name.toLowerCase())) problems.push(`catalog ${row.name}: missing repository mapping`);
    if (!await exists(path.join(root, 'targets', row.profile))) problems.push(`catalog ${row.name}: missing profile ${row.profile}`);
    if (!workspaceDirs.has(row.directory)) problems.push(`catalog ${row.name}: not in workspace file`);
    if (!row.kbProduct) problems.push(`catalog ${row.name}: missing KB product id`);
    else if (!await exists(path.join(skillsDir, 'sandbox-vuln-kb', 'kb', 'products', `${row.kbProduct}.yaml`))) {
      problems.push(`catalog ${row.name}: unknown KB product ${row.kbProduct}`);
    }
  }
  return { problems, linkCount, externalLinks, skills: skills.length, targets: catalog };
}
