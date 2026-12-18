import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import { compareRuns, planTeam, runTeam, validateTeamConfig } from '../src/teams.mjs';

const env = { ALPHA_API_KEY: 'synthetic-a', BETA_API_KEY: 'synthetic-b', GAMMA_API_KEY: 'synthetic-c' };
const noNetwork = { fetchImpl: () => { throw new Error('network must not be used'); }, env: {} };
const head = async () => 'a'.repeat(40);

function config() {
  const deployment = (name, family, key) => ({ model: `${name}-model`, family, endpoint: `https://${name}.example.invalid/v1/chat/completions`, api_key_env: key });
  return {
    schema_version: 1,
    models: { alpha: deployment('alpha', 'fam-a', 'ALPHA_API_KEY'), beta: deployment('beta', 'fam-b', 'BETA_API_KEY'), gamma: deployment('gamma', 'fam-c', 'GAMMA_API_KEY') },
    groups: {
      team: { 'code-analysis': ['alpha', 'beta'], 'logic-analysis': ['alpha'], fuzzing: ['beta'] },
      refute: { 'code-analysis': ['alpha'], refutation: ['gamma'] },
      solo: { 'code-analysis': [{ model: 'alpha', attempts: 2 }] },
      other: { 'logic-analysis': ['beta'] },
    },
    jobs: {
      audit: { target: 'example/fixture', group: 'team', workflow: 'independent-review-v1', mode: 'source',
        files: [{ path: 'source.rs', lines: [2, 4] }], focus: 'Review identity binding', max_output_tokens: 1000, timeout_seconds: 10 },
    },
  };
}

function withJob(changes) {
  const value = config();
  Object.assign(value.jobs.audit, changes);
  return value;
}

function candidate(line = 3, extra = {}) {
  return { title: 'Check identity', file: 'source.rs', line, boundary: 'agent->gateway', attacker_authority: 'sandbox workload',
    violated_assumption: 'identity', invariant: 'Bound identity', hypothesis: 'Needs caller evidence',
    counterevidence: 'No demonstrated failure', next_check: 'Read callers', status: 'confirmed', ...extra };
}

function reply(output, extra = {}) {
  return Response.json({ model: 'resolved-provider-model', choices: [{ finish_reason: 'stop', message: { content: JSON.stringify(output) } }],
    usage: { prompt_tokens: 50, completion_tokens: 30 }, ...extra });
}

async function fixture(context) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'sandbox-teams-'));
  context.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, 'targets'));
  await writeFile(path.join(root, 'targets', 'repositories.json'), '[]');
  const directory = path.join(root, 'checkout');
  await mkdir(directory);
  await writeFile(path.join(directory, 'source.rs'), 'line1\nline2\nfn main() {}\nline4\nsecret_line5\n');
  const refreshes = [];
  const acquire = async (_root, _target, options) => { refreshes.push(options.refresh); return { directory, refreshed: options.refresh }; };
  return { root, directory, acquire, refreshes };
}

const plan = (fx, value = config(), options = {}) => planTeam(fx.root, value, 'audit', { acquire: fx.acquire, head, ...options });

test('validation expands roles and attempts, and rejects unsafe or contradictory configurations', () => {
  assert.equal(validateTeamConfig(config(), 'audit').members.length, 4);
  assert.deepEqual(validateTeamConfig(withJob({ group: 'solo' }), 'audit').members.map(member => member.id), ['code-analysis-1-a1', 'code-analysis-1-a2']);
  const cells = validateTeamConfig(withJob({ workflow: 'cell-portfolio-v1', group: undefined, groups: ['solo', 'other'] }), 'audit');
  assert.deepEqual([...new Set(cells.members.map(member => member.cell))], ['solo', 'other']);
  const arms = config();
  arms.jobs.cells = { extends: 'audit', groups: ['solo', 'other'], workflow: 'cell-portfolio-v1' };
  arms.jobs.nested = { extends: 'cells' };
  assert.equal(validateTeamConfig(arms, 'cells').files[0].path, 'source.rs');
  assert.throws(() => validateTeamConfig(arms, 'nested'), /extend/);
  const invalid = [
    value => { value.jobs.audit.mode = 'lab'; },
    value => { value.jobs.audit.workflow = 'debate'; },
    value => { value.models.alpha.endpoint = 'http://remote.invalid/v1'; },
    value => { value.models.alpha.api_key = 'secret'; },
    value => { value.models.alpha.api_key_env = 'GITHUB_SECRET'; },
    value => { value.models.alpha.family = undefined; },
    value => { value.models.beta.api_key_env = 'ALPHA_API_KEY'; },
    value => { value.groups.team.shell = ['alpha']; },
    value => { value.groups.team['code-analysis'] = [null]; },
    value => { value.groups.team['code-analysis'] = [{ model: 'alpha', attempts: 9 }]; },
    value => { value.jobs.audit.group = 'refute'; },
    value => { value.jobs.audit.workflow = 'hunt-refute-v1'; value.groups.refute.refutation = ['alpha']; value.jobs.audit.group = 'refute'; },
    value => { value.jobs.audit.workflow = 'cell-portfolio-v1'; },
    value => { value.jobs.audit.budget_usd = 5; },
  ];
  for (const change of invalid) {
    const value = config(); change(value);
    assert.throws(() => validateTeamConfig(value, 'audit'));
  }
  for (const file of ['../outside', '.env', '.git/config', 'GIT~1/config', 'a\\b.rs', 'node_modules/x.js', 'vendor/x.go', 'certs/server.pem', 'C:/x']) {
    assert.throws(() => validateTeamConfig(withJob({ files: [file] }), 'audit'), /Excluded source path/, file);
  }
  assert.throws(() => validateTeamConfig(withJob({ files: [{ path: 'source.rs', lines: [4, 2] }] }), 'audit'));
  assert.throws(() => validateTeamConfig(withJob({ files: ['source.rs', 'source.rs'] }), 'audit'));
});

test('plans freeze excerpts and revision, refresh only on request, and require exact approval and keys before any call', async context => {
  const fx = await fixture(context);
  const prepared = await plan(fx);
  assert.deepEqual(fx.refreshes, [false]);
  assert.equal(prepared.revision, 'a'.repeat(40));
  assert.deepEqual(prepared.sourceFiles[0].lines, [2, 4]);
  assert.equal(prepared.destinations[0].api_key_env, 'ALPHA_API_KEY');
  await plan(fx, config(), { refresh: true });
  assert.deepEqual(fx.refreshes, [false, true]);
  await writeFile(path.join(fx.directory, 'source.rs'), 'changed after planning');
  await assert.rejects(runTeam(fx.root, prepared.runId, 'wrong', noNetwork), /Approval/);
  await assert.rejects(runTeam(fx.root, prepared.runId, prepared.hash, noNetwork), /ALPHA_API_KEY/);
  await assert.rejects(access(path.join(prepared.directory, 'started.json')), { code: 'ENOENT' });
  const calls = [];
  const fetchImpl = async (url, options) => {
    const request = JSON.parse(options.body);
    const payload = JSON.parse(request.messages[1].content);
    calls.push({ url, auth: options.headers.Authorization, payload });
    assert.equal(options.redirect, 'error');
    assert.equal(request.max_tokens, 1000);
    assert.equal(payload.candidates, undefined);
    return reply({ summary: 'Partial review', gaps: ['Callers omitted'], candidates: [candidate()] });
  };
  const result = await runTeam(fx.root, prepared.runId, prepared.hash, { fetchImpl, env });
  assert.equal(result.status, 'finished');
  assert.equal(calls.length, 4);
  assert.equal(calls[1].auth, 'Bearer synthetic-b');
  assert.equal(calls[0].payload.sources[0].text, '2: line2\n3: fn main() {}\n4: line4');
  assert.doesNotMatch(JSON.stringify(calls), /changed after|secret_line5/);
  const text = await readFile(result.results, 'utf8');
  const saved = JSON.parse(text);
  assert.equal(saved.revision, 'a'.repeat(40));
  assert.equal(saved.candidates.length, 4);
  assert.equal(saved.candidates[0].status, 'unverified');
  assert.equal(saved.cost_usd, null);
  assert.doesNotMatch(text, /synthetic-/);
  await assert.rejects(runTeam(fx.root, prepared.runId, prepared.hash, { fetchImpl, env }), { code: 'EEXIST' });
  assert.equal(calls.length, 4);
});

test('hunt-refute sends pooled anonymous candidates to a different-family refuter after all producers', async context => {
  const fx = await fixture(context);
  const prepared = await plan(fx, withJob({ workflow: 'hunt-refute-v1', group: 'refute' }));
  const order = [];
  const result = await runTeam(fx.root, prepared.runId, prepared.hash, { env, fetchImpl: async (_url, options) => {
    const request = JSON.parse(options.body);
    const payload = JSON.parse(request.messages[1].content);
    order.push(request.model);
    if (request.model === 'gamma-model') {
      assert.deepEqual(payload.candidates.map(item => item.id), ['c1']);
      assert.doesNotMatch(JSON.stringify(payload.candidates), /alpha|fam-a|member/);
      return reply({ summary: 'Review', gaps: [], reviews: [{ candidate: 'c1', stance: 'refuted', file: 'source.rs', line: 4, reason: 'Checked at line 4' }] });
    }
    return reply({ summary: 'Hunt', gaps: [], candidates: [candidate()] });
  } });
  assert.deepEqual(order, ['alpha-model', 'gamma-model']);
  const saved = JSON.parse(await readFile(result.results, 'utf8'));
  assert.equal(saved.reviews[0].stance, 'refuted');
  assert.equal(saved.candidates[0].status, 'unverified');
  assert.match(await readFile(result.report, 'utf8'), /Review by refutation-1 \(fam-c\): refuted/);
});

test('refuters are skipped without a call when producers submit no candidates', async context => {
  const fx = await fixture(context);
  const prepared = await plan(fx, withJob({ workflow: 'hunt-refute-v1', group: 'refute' }));
  let calls = 0;
  const result = await runTeam(fx.root, prepared.runId, prepared.hash, { env, fetchImpl: async () => {
    calls++;
    return reply({ summary: 'Nothing found in excerpt', gaps: ['Callers omitted'], candidates: [] });
  } });
  assert.equal(calls, 1);
  assert.equal(result.status, 'finished');
  assert.equal(JSON.parse(await readFile(result.results, 'utf8')).members[1].status, 'skipped');
});

test('provider failures, invalid citations, truncation, oversize and timeouts fail without retries', async context => {
  const fx = await fixture(context);
  const prepared = await plan(fx);
  let calls = 0;
  const result = await runTeam(fx.root, prepared.runId, prepared.hash, { env, fetchImpl: async () => {
    calls++;
    if (calls === 1) return new Response('sensitive provider error', { status: 429 });
    if (calls === 2) return reply({ summary: 's', gaps: [], candidates: [candidate(5)] });
    if (calls === 3) return Response.json({ usage: { prompt_tokens: 20, completion_tokens: 1000 }, choices: [{ finish_reason: 'length' }] });
    throw new DOMException('synthetic timeout', 'TimeoutError');
  } });
  assert.equal(calls, 4);
  assert.equal(result.status, 'partial-failure');
  const text = await readFile(result.results, 'utf8');
  const saved = JSON.parse(text);
  assert.doesNotMatch(text, /sensitive provider error/);
  assert.deepEqual(saved.members.map(member => member.status), ['failed', 'failed', 'failed', 'failed']);
  assert.match(saved.members[1].error, /Candidate cites/);
  assert.equal(saved.members[2].usage.completion_tokens, 1000);

  const oversized = await plan(fx);
  const big = await runTeam(fx.root, oversized.runId, oversized.hash, { env, fetchImpl: async () => new Response('x'.repeat(1000001)) });
  assert.equal(JSON.parse(await readFile(big.results, 'utf8')).members[0].error, 'API response exceeds limit');
});

test('source packets reject oversize, binary content, invalid ranges and directory links', async context => {
  const fx = await fixture(context);
  await writeFile(path.join(fx.directory, 'big.rs'), 'x'.repeat(210000));
  await writeFile(path.join(fx.directory, 'blob.rs'), Buffer.from([0x61, 0, 0x62]));
  await assert.rejects(plan(fx, withJob({ files: ['big.rs'] })), /exceeds/);
  await assert.rejects(plan(fx, withJob({ files: ['blob.rs'] })), /Binary/);
  await assert.rejects(plan(fx, withJob({ files: [{ path: 'source.rs', lines: [2, 99] }] })), /Line range/);
  await symlink(path.join(fx.root, 'targets'), path.join(fx.directory, 'linked'), process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(plan(fx, withJob({ files: ['linked/repositories.json'] })), /Symlink or junction/);
});

test('reports escape model-controlled Markdown', async context => {
  const fx = await fixture(context);
  const prepared = await plan(fx, withJob({ group: 'other' }));
  const result = await runTeam(fx.root, prepared.runId, prepared.hash, { env, fetchImpl: async () =>
    reply({ summary: 's', gaps: [], candidates: [candidate(3, { title: '<img src=x>`code`\n# heading' })] }) });
  const report = await readFile(result.report, 'utf8');
  assert.doesNotMatch(report, /<img|[^\\]`code|\n# heading/);
  assert.match(report, /&lt;img/);
});

test('compare reports overlap only for runs over identical inputs', async context => {
  const fx = await fixture(context);
  const team = await plan(fx);
  const solo = await plan(fx, withJob({ group: 'solo' }));
  const fetchImpl = async (_url, options) => {
    const line = options.headers.Authorization === 'Bearer synthetic-b' ? 4 : 3;
    return reply({ summary: 's', gaps: [], candidates: [candidate(line)] });
  };
  await runTeam(fx.root, team.runId, team.hash, { env, fetchImpl });
  await runTeam(fx.root, solo.runId, solo.hash, { env, fetchImpl: async () =>
    Response.json({ choices: [{ finish_reason: 'stop', message: { content: JSON.stringify({ summary: 's', gaps: [], candidates: [candidate(3)] }) } }] }) });
  const pending = await plan(fx);
  const comparison = await compareRuns(fx.root, [team.runId, solo.runId, pending.runId]);
  assert.equal(comparison.comparable, true);
  const [teamRow, soloRow, pendingRow] = comparison.runs;
  assert.equal(teamRow.distinctLocations, 2);
  assert.equal(teamRow.uniqueLocations, 1);
  assert.equal(soloRow.uniqueLocations, 0);
  assert.equal(soloRow.tokens, null);
  assert.deepEqual(teamRow.tokens, { prompt: 200, completion: 120 });
  assert.equal(pendingRow.status, 'not-run');
  const changed = await plan(fx, withJob({ focus: 'Different focus' }));
  assert.equal((await compareRuns(fx.root, [team.runId, changed.runId])).comparable, false);
  await assert.rejects(compareRuns(fx.root, [team.runId]), /at least two/);
  await assert.rejects(compareRuns(fx.root, [team.runId, '../x']), /Invalid identifier/);
});

test('CLI validates configuration, rejects unapproved execution and unsafe result ids without API calls', async context => {
  const fx = await fixture(context);
  const file = path.join(fx.root, 'teams.json');
  await writeFile(file, JSON.stringify(config()));
  const run = promisify(execFile);
  const cli = fileURLToPath(new URL('../compartment-redteam.mjs', import.meta.url));
  const result = await run(process.execPath, [cli, 'team', 'validate', file, 'audit']);
  assert.equal(JSON.parse(result.stdout).members.length, 4);
  await assert.rejects(run(process.execPath, [cli, 'team', 'run', 'missing']), error => /Usage:/.test(error.stderr));
  await assert.rejects(run(process.execPath, [cli, 'team', 'results', '../outside']), error => /Invalid identifier/.test(error.stderr));
  await assert.rejects(run(process.execPath, [cli, 'clean', '--deep', '--force']), error => /Usage:/.test(error.stderr));
});
