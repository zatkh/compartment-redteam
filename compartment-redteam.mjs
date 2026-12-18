#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confined, identifier, validatePolicy } from './src/config.mjs';
import { validateCases } from './src/case-check.mjs';
import { gitMetadata } from './src/git-metadata.mjs';
import { inventory } from './src/inventory.mjs';
import { checkRepository, parseCatalog } from './src/repo-check.mjs';
import { addTarget, loadTargets, resolveTarget } from './src/target-store.mjs';
import { cleanManaged, initializeStore, initializeTarget, managedDirectory } from './src/managed-checkouts.mjs';
import { prepareScan } from './src/scan.mjs';
import { compareRuns, planTeam, runTeam, validateTeamConfig } from './src/teams.mjs';

const root = path.dirname(fileURLToPath(import.meta.url));
const limits = validatePolicy({
  id: 'baseline', mode: 'source', scanners: ['source-inventory'], allowedHosts: ['none'], families: ['baseline'],
  timeoutSeconds: 600, maxOutputBytes: 16 * 1024 * 1024, maxFiles: 500000, maxFileBytes: 8 * 1024 * 1024,
  allowExternal: false, allowNetwork: false,
});

async function selectTargets(names) {
  const catalog = parseCatalog(await readFile(path.join(root, 'targets', 'catalog.md'), 'utf8'));
  const registered = (await loadTargets(root)).targets.map(target => ({
    ...target, ...catalog.find(row => row.name.toLowerCase() === target.name.toLowerCase()),
  }));
  if (!names.length || (names.length === 1 && names[0] === 'all')) return registered;
  const selected = names.map(name => {
    const matches = registered.filter(row => row.name.toLowerCase() === name.toLowerCase() || row.id === name.toLowerCase() || row.isolationClass === name);
    if (!matches.length) throw new Error(`Unknown target or class: ${name}`);
    return matches;
  }).flat();
  return [...new Map(selected.map(row => [row.name, row])).values()];
}

async function baseline(names) {
  const results = [];
  for (const target of await selectTargets(names)) {
    const directory = await managedDirectory(root, target) ?? (target.directory ? path.resolve(root, '..', target.directory) : null);
    if (!directory) throw new Error(`No checkout for ${target.id}; run init ${target.id} first`);
    const entry = { target: target.name, directory, isolationClass: target.isolationClass, profile: target.profile ? `targets/${target.profile}` : null, kbProduct: target.kbProduct };
    try {
      Object.assign(entry, await gitMetadata(directory, limits));
    } catch (error) {
      entry.gitError = error.message.split('\n')[0];
    }
    entry.inventory = await inventory(directory, limits);
    results.push(entry);
  }
  return { generatedAt: new Date().toISOString(), executionType: 'source-only', targets: results };
}

async function main([command, ...args]) {
  if (command === 'team') {
    const [action, file, jobOrFlag, hash] = args;
    const refresh = action === 'plan' && args.length === 4 && hash === '--refresh';
    if (['validate', 'plan'].includes(action) && (args.length === 3 || refresh)) {
      const config = JSON.parse(await readFile(path.resolve(file), 'utf8'));
      const result = action === 'validate' ? validateTeamConfig(config, jobOrFlag) : await planTeam(root, config, jobOrFlag, { refresh });
      console.log(JSON.stringify(result, null, 2));
      return 0;
    }
    if (action === 'run' && args.length === 4 && jobOrFlag === '--approve') {
      const result = await runTeam(root, file, hash);
      console.log(JSON.stringify(result, null, 2));
      return result.status === 'finished' ? 0 : 1;
    }
    if (action === 'results' && args.length === 2) {
      const directory = await confined(root, `reports/${identifier(file)}`);
      console.log(await readFile(await confined(directory, 'results.json'), 'utf8'));
      return 0;
    }
    if (action === 'compare' && args.length >= 3) {
      console.log(JSON.stringify(await compareRuns(root, args.slice(1)), null, 2));
      return 0;
    }
    throw new Error('Usage: team validate <config.json> <job> | team plan <config.json> <job> [--refresh] | team run <run-id> --approve <plan-hash> | team results <run-id> | team compare <run-id> <run-id> [...]');
  }
  if (command === 'list' && args.length === 0) {
    console.log(JSON.stringify((await loadTargets(root)).targets, null, 2));
    return 0;
  }
  if (command === 'add' && args.length === 1) {
    console.log(JSON.stringify(await addTarget(root, args[0]), null, 2));
    return 0;
  }
  if (command === 'init' && args.length <= 1) {
    const result = args.length ? await initializeTarget(root, await addTarget(root, args[0])) : await initializeStore(root);
    console.log(JSON.stringify(result, null, 2));
    return 0;
  }
  if (command === 'scan' && args.length === 1) {
    console.log(JSON.stringify(await prepareScan(root, args[0], limits), null, 2));
    return 0;
  }
  const cleanFlags = args.filter(arg => arg.startsWith('--'));
  if (command === 'clean' && args.length - cleanFlags.length <= 1 && new Set(cleanFlags).size === cleanFlags.length &&
      cleanFlags.every(flag => ['--yes', '--deep'].includes(flag))) {
    const selector = args.find(arg => !arg.startsWith('--')) ?? 'all';
    const id = selector === 'all' ? 'all' : (await resolveTarget(root, selector)).id;
    console.log(JSON.stringify(await cleanManaged(root, id, { yes: args.includes('--yes'), deep: args.includes('--deep') }), null, 2));
    return 0;
  }
  if (command === 'validate-cases' && args.length === 1) {
    const problems = validateCases(JSON.parse(await readFile(path.resolve(args[0]), 'utf8')));
    for (const problem of problems) console.log(`PROBLEM ${problem}`);
    console.log(`Case artifact: ${problems.length} problem(s). This checks consistency, not security or evidence truth.`);
    return problems.length ? 1 : 0;
  }
  if (command === 'validate') {
    const { problems, linkCount, externalLinks, skills, targets } = await checkRepository(root);
    console.log(`Checked ${linkCount} internal links, ${skills} skills, ${targets.length} catalog targets; skipped ${externalLinks} optional sibling links.`);
    for (const problem of problems) console.log(`PROBLEM ${problem}`);
    return problems.length ? 1 : 0;
  }
  if (command === 'baseline') {
    console.log(JSON.stringify(await baseline(args), null, 2));
    return 0;
  }
  if (command === 'inventory' && args.length === 1) {
    console.log(JSON.stringify(await inventory(path.resolve(args[0]), limits), null, 2));
    return 0;
  }
  console.error('Usage: compartment-redteam.mjs team <validate|plan|run|results|compare> ... | init [target] | add <name|owner/repo|GitHub URL> | list | scan <target> | clean [target|all] [--deep] [--yes] | validate | validate-cases <file> | baseline [target|class|all ...] | inventory <directory>');
  return 2;
}

main(process.argv.slice(2)).then(code => { process.exitCode = code; }, error => {
  console.error(error.message);
  process.exitCode = 1;
});
