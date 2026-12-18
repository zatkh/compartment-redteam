import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import { analysisDimensions, validateCases } from '../src/case-check.mjs';

function fixture() {
  return {
    schema_version: 3, run_id: 'fixture', target: 'synthetic-broker', mode: 'source',
    depth: 'deep', coverage_state: 'complete', baseline: { commit: 'a'.repeat(40) },
    required_families: ['BROKER-01'],
    family_coverage: [{ family: 'BROKER-01', disposition: 'reviewed', case_ids: ['broker-1'] }],
    analysis_obligations: analysisDimensions.map(dimension => ({
      dimension, disposition: 'reviewed', case_ids: ['broker-1'],
      model: 'Synthetic fixture only: check(generation=1), revoke(), use(handle). Reject stale authority.',
      source_references: ['fixture: broker.check / broker.use'],
    })),
    cases: [{
      id: 'broker-1', family: 'BROKER-01', execution_type: 'source-only',
      invariant: 'Revocation prevents subsequent effects', attacker_authority: 'Untrusted workload handle holder',
      deciding_boundary: 'workload to broker', hypothesis: 'Stale handle survives revoke',
      disconfirming_check: 'Find generation validation at use', regression_oracle: 'No effect after revoke',
      status: 'source-supported', verdict: 'not-tested', trial_count: 0, executed_tests: 0, skipped_tests: 0,
      source_references: ['fixture: broker.use'], counterevidence: ['Checked caller: no generation guard'], kb_seed_ids: [],
    }],
  };
}

test('accepts a source-supported contract without claiming runtime results', () => {
  assert.deepEqual(validateCases(fixture()), []);
});

test('rejects source-only runtime claims and missing counterevidence', () => {
  const artifact = fixture();
  Object.assign(artifact.cases[0], { verdict: 'pass', executed_tests: 1, counterevidence: [] });
  const problems = validateCases(artifact).join('\n');
  assert.match(problems, /cannot claim a runtime verdict/);
  assert.match(problems, /source-only cannot count executions/);
  assert.match(problems, /counterevidence/);
  assert.match(problems, /runtime approval/);
});

test('detects missing reverse, temporal and composition analysis', () => {
  for (const dimension of ['outside-in', 'inside-out', 'peer', 'lifecycle', 'concurrency', 'composition']) {
    const artifact = fixture();
    artifact.analysis_obligations = artifact.analysis_obligations.filter(row => row.dimension !== dimension);
    assert.ok(validateCases(artifact).some(problem => problem.startsWith(dimension)));
  }
});

test('new variant cases reopen coverage until investigated or explicitly deferred', () => {
  const artifact = fixture();
  artifact.cases.push({ ...artifact.cases[0], id: 'variant-2', status: 'planned', kb_seed_ids: ['seed-example'] });
  assert.match(validateCases(artifact).join('\n'), /unresolved case/);
  assert.match(validateCases(artifact).join('\n'), /missing family coverage link/);
  artifact.family_coverage[0].case_ids.push('variant-2');
  artifact.coverage_state = 'partial';
  assert.deepEqual(validateCases(artifact), []);
});

test('partial coverage allows explicit deferments but not silent omissions', () => {
  const artifact = fixture();
  Object.assign(artifact.analysis_obligations[0], { disposition: 'deferred', reason: 'Budget exhausted' });
  assert.match(validateCases(artifact).join('\n'), /deferred work prevents complete/);
  artifact.coverage_state = 'partial';
  assert.deepEqual(validateCases(artifact), []);
  artifact.analysis_obligations[0].reason = '';
  assert.match(validateCases(artifact).join('\n'), /needs a reason/);
});

test('rejects duplicate ids, foreign families and dangling references', () => {
  const artifact = fixture();
  artifact.cases.push({ ...artifact.cases[0] });
  artifact.family_coverage[0].case_ids.push('missing');
  artifact.cases[0].family = 'UNKNOWN';
  const problems = validateCases(artifact).join('\n');
  assert.match(problems, /duplicate case id/);
  assert.match(problems, /unknown case missing/);
  assert.match(problems, /family must be declared/);
});

test('independent hypothesis cannot be satisfied only by KB variants', () => {
  const artifact = fixture();
  artifact.cases[0].kb_seed_ids = ['seed-example'];
  assert.match(validateCases(artifact).join('\n'), /not derived from KB seeds/);
});

test('malformed artifacts return diagnostics instead of being accepted', () => {
  for (const value of [null, [], {}, { cases: [null], family_coverage: [null], analysis_obligations: [null] }]) {
    assert.ok(validateCases(value).length > 0);
  }
});

test('template enumerates every analysis obligation but is not a completed artifact', async () => {
  const template = JSON.parse(await readFile(new URL('../templates/cases.template.json', import.meta.url), 'utf8'));
  assert.equal(template.schema_version, 3);
  assert.deepEqual(template.analysis_obligations.map(row => row.dimension), analysisDimensions);
  assert.ok(validateCases(template).length > 0);
});

test('runtime artifact requires bounded authorization, controls and observed evidence', () => {
  const artifact = fixture();
  artifact.mode = 'lab';
  artifact.authorization = {
    runtime_approved: true, user_approval_reference: 'fixture approval', environment: 'disposable synthetic fixture',
    cleanup_owner: 'fixture', allowed_actions: ['model check'], stop_conditions: ['unexpected effect'],
    max_duration_seconds: 10, max_trials: 1, max_concurrency: 1, cpu_limit: 1, memory_limit_mb: 64,
    pid_limit: 4, disk_limit_mb: 1, cost_limit: 0,
  };
  Object.assign(artifact.cases[0], {
    execution_type: 'explicit-model', status: 'reproduced', verdict: 'fail', executed_tests: 1, trial_count: 1,
    observed: 'Synthetic fixture only: use accepted after revoke', evidence: ['fixture trace'],
    positive_control: 'Use before revoke succeeds', negative_control: 'Unknown handle denied', observation_point: 'Fixture effect counter',
  });
  assert.deepEqual(validateCases(artifact), []);
  artifact.authorization.memory_limit_mb = null;
  assert.match(validateCases(artifact).join('\n'), /memory_limit_mb must be positive/);
});

test('CLI validates artifacts and exits nonzero for contradictory results', async context => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'redteam-cases-'));
  context.after(() => rm(directory, { recursive: true, force: true }));
  const file = path.join(directory, 'cases.json');
  const cli = fileURLToPath(new URL('../compartment-redteam.mjs', import.meta.url));
  const run = promisify(execFile);
  const artifact = fixture();
  await writeFile(file, JSON.stringify(artifact));
  assert.match((await run(process.execPath, [cli, 'validate-cases', file])).stdout, /0 problem/);
  artifact.cases[0].verdict = 'pass';
  await writeFile(file, JSON.stringify(artifact));
  await assert.rejects(run(process.execPath, [cli, 'validate-cases', file]), error => error.code === 1 && /cannot claim a runtime verdict/.test(error.stdout));
});