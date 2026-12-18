# Multi-Model Source Reviews

For the native Python workflow with local models, use the
[Python quickstart](python-quickstart.md). It requires no Node.js and supports
keyless loopback endpoints. The instructions below describe the legacy
JavaScript runner and its plan format, which remain available for earlier runs.

The first version uses public APIs directly. No model conversion, fine-tuning,
Hugging Face upload, model download or GPU server is required. A local serving
endpoint is also supported if it implements the same API.

Requires Node.js 22+ and Git. There are no additional npm or Python dependencies.

## Configure a Group

Start with [the example configuration](../templates/teams.example.json). Put a
working local configuration under ignored `.sandbox/`, after `node compartment-redteam.mjs init`.
Edit it in your editor. Never put API keys in the file; `api_key_env` names the
environment variable from which the runner reads the key at execution time.
Set those variables directly in your terminal, not in chat or tracked scripts.

Each model entry specifies the full Chat Completions URL, the exact provider model
ID, a model family and its API-key environment variable. The template defines the
[default models](default-models.md): provider-served models use the Hugging Face
router with `HF_TOKEN`, and the rest use loopback servers you start yourself. A
model's listing does not establish API availability, licence permission or provider
data policy.

The endpoint must support `POST` with `messages`, `model`, `max_tokens`,
`stream: false` and `response_format: {"type":"json_object"}`. Native Anthropic,
Gemini, Responses-only APIs and models requiring different parameters are not
supported by this adapter. Use a provider's compatible endpoint where available;
otherwise an adapter must be added. Requests do not follow redirects. HTTPS is
required except for loopback HTTP. API keys use Bearer authentication.

A group is just role assignments:

```json
{
  "boundary-team": {
    "code-analysis": ["coder-a", "coder-b"],
    "logic-analysis": ["reasoner"],
    "fuzzing": ["fuzz-planner"]
  }
}
```

Change a job's `group` to `solo` in the example for a single-model review. A model
can appear in more than one role; each assignment produces a separate API call.
Members run sequentially, with independent conversations and no shared responses.

## Define a Job

A job names a target, group, `independent-review-v1` workflow, `source` mode,
explicit source `files`, a `focus`, `max_output_tokens` and `timeout_seconds`.
Only those listed files are sent; there is no automatic repository-wide upload,
retrieval loop, target script execution or access to the rest of the checkout.

Pick deciding implementation files, callers and nearby tests rather than only a
crate root. The example's single file illustrates configuration, not adequate
OpenShell security coverage. Omitted context must be reported as gaps.

The source packet is limited to 40 distinct files and 200,000 bytes total. Hidden
paths, common key files, symlinks, directory junctions and binary files are rejected.
This is not secret detection: inspect every selected file before approving uploads.
Paths are relative to the managed target checkout and must use `/` separators.

The only supported roles are `code-analysis`, `logic-analysis` and `fuzzing`, with
at most eight members. Fuzzing means harness review and test planning, never running
a fuzzer. Unsupported workflow, runtime or budget fields fail validation rather
than being silently ignored.

## Plan, Inspect, Approve

Run from the framework root, using your configured local file:

```sh
node compartment-redteam.mjs team validate .sandbox/teams.json openshell-source
node compartment-redteam.mjs team plan .sandbox/teams.json openshell-source
```

`validate` is offline. `plan` registers the selected repository, clones it into
ignored `bin/<target-id>/` if missing, or refreshes a clean managed clone to its
current upstream default branch. It refuses to overwrite local edits. It reads
the selected files and writes a frozen `reports/<run-id>/plan.json`. Planning
contacts GitHub for acquisition but does not contact an inference provider.

Inspect that plan: it contains the exact source text and hashes, prompts, model
IDs, endpoint destinations, focus, limits and limitations. The command prints its
run ID and SHA-256 approval hash. Only after approving the selected source's
disclosure, endpoints, model policies and potential charges, execute:

```sh
node compartment-redteam.mjs team run <run-id> --approve <plan-hash>
node compartment-redteam.mjs team results <run-id>
```

The explicit hash is a local human approval mechanism, not a signed enterprise
authorization service or a protection against someone already able to edit and
execute local code. A mismatched or modified plan is rejected before API calls.
The runner uses the stored source packet, not files that may have changed since
planning. The approval authorizes disclosure to every destination listed in it.

## Read Results

Each run writes:

```text
reports/<run-id>/plan.json       Frozen inputs and approval hash
reports/<run-id>/started.json    Exclusive start marker preventing duplicate runs
reports/<run-id>/results.json    Per-member submissions, status, usage and timings
reports/<run-id>/report.md       Local human-readable report
```

Each member reports a summary, unverified candidates and gaps. Candidate references
must point to supplied files and valid lines. Model-provided confirmation labels
are discarded. The report never establishes reproduction or complete coverage.
These submissions are not schema-v3 case artifacts and cannot be passed directly
to `validate-cases`; converting them into investigated cases remains review work.

Failed members stay visible; HTTP errors, truncation, invalid JSON/citations,
timeouts and excessive response bodies are failures, not empty successful reviews.
The process exits nonzero for partial failure. Reported token usage is retained
when available, including on invalid submissions. API keys and provider error
bodies are not written to reports. Model output may still be sensitive or wrong;
do not publish it without review. Ignored reports are not encrypted or access-controlled.

## Limits of V1

- One request per member, no automatic retries, debate, voting, runtime tools or fuzzing.
- At most 8,192 output tokens per call, 300 seconds per request and 1 MB per response.
- No automatic pricing or dollar cap. Total output ceiling is members times the
  configured per-call limit; source size is not a tokenizer-exact input bound.
  Set provider-side spending limits before use. Billing after a timeout may be uncertain.
- No automatic resume or rerun of an existing plan. Its start marker intentionally
  prevents duplicate charges after interruption. Preserve the partial results;
  create and approve a new plan for an intentional retry, which may incur new charges.
- No guarantee of reproducibility from moving API aliases. Prefer versioned model
  IDs; results record the provider-reported model name where supplied.
- No automated experiment scoring, deduplication, independent evidence gate or
  statistical claims about which group is best. Compare per-member artifacts
  manually; candidate counts alone do not measure security effectiveness.

The CLI is separate from the existing VS Code campaign agent. That agent's source
mode does not acquire permission to invoke paid APIs or upload source automatically.
The broader [orchestration design](multi-model-orchestration-design.md) remains the
roadmap for controlled comparisons and independently verified results.