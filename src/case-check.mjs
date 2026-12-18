export const analysisDimensions = [
  'outside-in', 'inside-out', 'peer', 'lifecycle', 'concurrency',
  'composition', 'failure-handling', 'resource-isolation', 'independent-hypothesis',
];

const statuses = ['planned', 'source-supported', 'reproduced', 'blocked', 'inconclusive', 'not-applicable'];
const executions = ['source-only', 'explicit-model', 'local-demonstration', 'target-runtime'];
const dispositions = ['reviewed', 'deferred', 'not-applicable'];
const meaningful = value => typeof value === 'string' && value.trim().length > 0
  && !/^(REQUIRED|UNRECORDED|UNSELECTED|UNASSESSED|REPLACE.*)$/i.test(value.trim());
const list = value => Array.isArray(value) ? value : [];

export function validateCases(document) {
  const problems = [];
  const require = (condition, message) => { if (!condition) problems.push(message); };
  if (!document || typeof document !== 'object' || Array.isArray(document)) return ['case document must be an object'];
  require(document.schema_version === 3, 'schema_version must be 3');
  for (const field of ['run_id', 'target']) require(meaningful(document[field]), `${field} is required`);
  require(['source', 'plan', 'lab', 'regression'].includes(document.mode), 'invalid campaign mode');
  require(/^[a-f0-9]{40}$/.test(document.baseline?.commit ?? ''), 'baseline.commit must be a full revision');
  require(['triage', 'deep'].includes(document.depth), 'depth must be triage or deep');
  require(['partial', 'complete'].includes(document.coverage_state), 'coverage_state must be partial or complete');

  const cases = list(document.cases);
  const caseMap = new Map();
  require(cases.length > 0, 'at least one case is required');
  for (const entry of cases) {
    if (!entry || typeof entry !== 'object') { problems.push('case must be an object'); continue; }
    require(meaningful(entry.id) && !caseMap.has(entry.id), `invalid or duplicate case id: ${entry.id}`);
    caseMap.set(entry.id, entry);
    for (const field of ['family', 'invariant', 'attacker_authority', 'deciding_boundary', 'hypothesis', 'disconfirming_check', 'regression_oracle']) {
      require(meaningful(entry[field]), `${entry.id}: ${field} is required`);
    }
    require(statuses.includes(entry.status), `${entry.id}: invalid status`);
    require(executions.includes(entry.execution_type), `${entry.id}: invalid execution_type`);
    require(['not-tested', 'pass', 'fail', 'inconclusive'].includes(entry.verdict), `${entry.id}: invalid verdict`);
    for (const field of ['trial_count', 'executed_tests', 'skipped_tests']) {
      require(Number.isSafeInteger(entry[field]) && entry[field] >= 0, `${entry.id}: invalid ${field}`);
    }
    if (entry.execution_type === 'source-only' || ['planned', 'source-supported', 'blocked', 'not-applicable'].includes(entry.status)) {
      require(entry.verdict === 'not-tested', `${entry.id}: unexecuted/source evidence cannot claim a runtime verdict`);
    }
    if (entry.execution_type === 'source-only') {
      require(entry.executed_tests === 0 && entry.trial_count === 0, `${entry.id}: source-only cannot count executions`);
      require(entry.status !== 'reproduced', `${entry.id}: source-only cannot be reproduced`);
    }
    if (['source', 'plan'].includes(document.mode)) {
      require(entry.executed_tests === 0 && entry.trial_count === 0 && entry.status !== 'reproduced', `${entry.id}: source/plan mode cannot execute cases`);
    }
    if (entry.status === 'source-supported') {
      require(list(entry.source_references).length > 0, `${entry.id}: source-supported needs source references`);
      require(list(entry.counterevidence).length > 0, `${entry.id}: source-supported needs recorded counterevidence checks`);
    }
    if (['blocked', 'inconclusive', 'not-applicable'].includes(entry.status)) {
      require(meaningful(entry.disposition_reason), `${entry.id}: disposition_reason is required`);
    }
    if (entry.status === 'reproduced' || ['pass', 'fail'].includes(entry.verdict)) {
      require(entry.status === 'reproduced' && entry.executed_tests > 0 && entry.trial_count > 0,
        `${entry.id}: runtime result needs reproduced status and execution counts`);
      require(meaningful(entry.observed) && list(entry.evidence).length > 0, `${entry.id}: runtime result needs observations and evidence`);
      for (const field of ['positive_control', 'negative_control', 'observation_point']) {
        require(meaningful(entry[field]), `${entry.id}: runtime result needs ${field}`);
      }
    }
    if (entry.executed_tests > 0 || entry.trial_count > 0 || entry.status === 'reproduced') {
      const approval = document.authorization ?? {};
      require(['lab', 'regression'].includes(document.mode) && approval.runtime_approved === true,
        `${entry.id}: execution needs lab/regression mode and recorded runtime approval`);
      for (const field of ['user_approval_reference', 'environment', 'cleanup_owner']) {
        require(meaningful(approval[field]), `${entry.id}: authorization.${field} is required`);
      }
      for (const field of ['allowed_actions', 'stop_conditions']) {
        require(list(approval[field]).length > 0, `${entry.id}: authorization.${field} is required`);
      }
      for (const field of ['max_duration_seconds', 'max_trials', 'max_concurrency', 'cpu_limit', 'memory_limit_mb', 'pid_limit', 'disk_limit_mb']) {
        require(Number.isFinite(approval[field]) && approval[field] > 0, `${entry.id}: authorization.${field} must be positive`);
      }
      require(Number.isFinite(approval.cost_limit) && approval.cost_limit >= 0, `${entry.id}: authorization.cost_limit is required`);
    }
    if (document.coverage_state === 'complete') {
      require(['source-supported', 'reproduced', 'not-applicable'].includes(entry.status), `${entry.id}: unresolved case prevents complete coverage`);
    }
  }

  const checkReferences = (row, label) => {
    const ids = list(row.case_ids);
    require(new Set(ids).size === ids.length, `${label}: duplicate case references`);
    for (const id of ids) require(caseMap.has(id), `${label}: unknown case ${id}`);
    return ids;
  };
  const checkDisposition = (row, label) => {
    require(dispositions.includes(row.disposition), `${label}: invalid disposition`);
    const ids = checkReferences(row, label);
    if (row.disposition === 'reviewed') require(ids.length > 0, `${label}: reviewed needs cases`);
    else require(meaningful(row.reason), `${label}: deferred/not-applicable needs a reason`);
    if (document.coverage_state === 'complete') require(row.disposition !== 'deferred', `${label}: deferred work prevents complete coverage`);
    return ids;
  };
  const families = list(document.required_families);
  require(families.length > 0 && families.every(meaningful) && new Set(families).size === families.length,
    'required_families must contain unique profile family ids');
  const coverage = list(document.family_coverage);
  for (const family of families) require(coverage.filter(row => row?.family === family).length === 1, `${family}: needs exactly one coverage row`);
  for (const row of coverage) {
    if (!row || typeof row !== 'object') { problems.push('invalid family coverage row'); continue; }
    require(families.includes(row.family), `unknown coverage family: ${row.family}`);
    for (const id of checkDisposition(row, row.family)) {
      require(caseMap.get(id)?.family === row.family, `${row.family}: case ${id} belongs to another family`);
    }
  }
  for (const entry of cases.filter(value => value && typeof value === 'object')) {
    require(families.includes(entry.family), `${entry.id}: family must be declared in required_families`);
    require(coverage.some(row => row?.family === entry.family && list(row.case_ids).includes(entry.id)), `${entry.id}: missing family coverage link`);
  }

  const obligations = list(document.analysis_obligations);
  for (const dimension of analysisDimensions) require(obligations.filter(row => row?.dimension === dimension).length === 1, `${dimension}: needs exactly one analysis obligation`);
  for (const row of obligations) {
    if (!row || typeof row !== 'object') { problems.push('invalid analysis obligation'); continue; }
    require(analysisDimensions.includes(row.dimension), `unknown analysis dimension: ${row.dimension}`);
    checkDisposition(row, row.dimension);
    if (row.disposition === 'reviewed') {
      require(meaningful(row.model) && list(row.source_references).length > 0, `${row.dimension}: reviewed needs a model and source references`);
    }
    if (row.dimension === 'independent-hypothesis') {
      require(row.disposition !== 'not-applicable', 'independent-hypothesis cannot be not-applicable');
      if (row.disposition === 'reviewed') {
        require(list(row.case_ids).some(id => caseMap.has(id) && list(caseMap.get(id).kb_seed_ids).length === 0),
          'independent-hypothesis needs a case not derived from KB seeds');
      }
    }
  }
  return problems;
}