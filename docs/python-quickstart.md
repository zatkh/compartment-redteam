# Python Multi-Model Reviews

The native Python runner orchestrates text-only models using OpenAI-compatible
Chat Completions endpoints. Use local model servers for a fully local review;
hosted HTTPS endpoints remain optional. No audio or image inputs are implemented.

Requires Python 3.12+ and Git. There are no third-party Python packages or Node.js
dependencies. Run commands from the framework root. Python orchestrates requests;
Ollama, vLLM or another separately started server loads and runs the model weights.

See [Platform Support](platform-support.md) for Windows PowerShell and macOS/Linux
venv commands, interpreter naming, UTF-8 settings and backend platform limits.

## Start Local Models

With Ollama installed, download models explicitly and start its server:

```sh
ollama pull qwen2.5-coder:7b
ollama pull deepseek-r1:8b
ollama serve
```

Skip `ollama serve` when the Ollama application already serves port 11434.
Downloads need network access and enough disk space; inference needs sufficient
RAM/VRAM. These example IDs are configurable, not hardware recommendations or a
guarantee of valid structured responses. Check each model's licence.

[templates/teams.local.json](../templates/teams.local.json) defines a local team,
a solo group and a hunt/refute job. It defaults to loopback port 11434 with no
API key. For vLLM, change the endpoint (usually port 8000) and model IDs to match
your deployment. The runner does not install servers or download models.

## Configure and Plan

```sh
python -m compartment_redteam team validate templates/teams.local.json local-source
python -m compartment_redteam team plan templates/teams.local.json local-source --checkout .
```

This selects only this framework's README for a smoke test. For actual review,
edit `files` and `focus` and select the target's existing Git checkout with
`--checkout`. You can keep a working config in ignored `.sandbox/`.
Paths in `files` use `/` separators and are relative to that checkout.
The job's `target` is a report label; verify it agrees with the chosen checkout.

`validate` is offline. `plan` reads only the explicit local Git checkout and
writes a frozen `reports/<run-id>/plan.json`. It never clones, refreshes, modifies
or executes the target, and contacts neither GitHub nor an inference provider.
Git HEAD and exact file hashes are recorded. Selected uncommitted changes are
included; file hashes, not HEAD alone, identify the reviewed text.

The existing [hosted template](../templates/teams.example.json) is also supported.
Authenticated model entries use `api_key_env` to name an environment variable,
never a literal key. Set keys directly in the terminal, not chat. Omit the field
only for keyless loopback endpoints; remote endpoints require it.

Endpoints must accept `POST` with `messages`, `model`, `max_tokens`,
`stream: false` and `response_format: {"type":"json_object"}`. Native Anthropic,
Gemini and Responses-only APIs are not supported. Requests never follow redirects.
HTTPS is required except for loopback HTTP. Loopback requests bypass environment
proxies. Remote requests can use your normal proxy settings and Bearer API keys.

## Inspect and Approve

Inspect the printed plan path. It freezes source excerpts, hashes, prompts,
destinations, model IDs, roles and limits. Approve only after reviewing source
disclosure, model policies and potential charges:

```sh
python -m compartment_redteam team run <run-id> --approve <plan-hash>
python -m compartment_redteam team results <run-id>
python -m compartment_redteam team compare <run-id> <other-run-id>
```

Approval requires the exact unmodified Python plan hash before any model request.
The runner uses frozen excerpts even if checkout files subsequently change.
An exclusive start marker prevents duplicate execution; interrupted runs are not
automatically resumed or retried. Preserve partial results and explicitly create
and approve a new plan for an intentional retry. The hash is a local human approval
mechanism, not a signature or protection against a compromised local account.

Python plans have a distinct versioned format and cannot reuse JavaScript plan
hashes. Existing JavaScript plans remain usable with the JavaScript CLI. This
migration covers the team workflow; repository management and the VS Code campaign
agent's existing commands have not been ported. Global `--root <directory>` before
`team` selects another existing framework reports root.

## Workflows and Results

Supported roles are `code-analysis`, `logic-analysis`, `fuzzing` and `refutation`.
Fuzzing means test planning, never executing a fuzzer. Workflows are:

- `independent-review-v1`: isolated producer calls; union of candidates, no voting.
- `hunt-refute-v1`: producers first, then refuters from other model families receive
  pooled candidates without producer identities. Stances never adjudicate findings.
- `cell-portfolio-v1`: two to four independent groups; union of candidates.

Members run sequentially in independent conversations. Limits are twelve model
calls, forty source selections, 200,000 source bytes, 8,192 output tokens per call,
a configured socket timeout of at most 300 seconds, and 1 MB per response.
Hidden/key paths, symlinks, junctions and binary files are rejected. This is not
secret detection: review all selected source before approval. There are no runtime
tools, automatic retries, dollar caps, model availability checks or model downloads.

Each run saves a plan, exclusive start marker, incremental results and Markdown report:

```text
reports/<run-id>/plan.json
reports/<run-id>/started.json
reports/<run-id>/results.json
reports/<run-id>/report.md
```

Candidates must cite supplied files and lines. Model-provided confirmation labels
are discarded; candidates remain unverified and source-only. Failures stay visible
and cause a nonzero exit status. Model usage is recorded when supplied; cost is
unknown. Provider error bodies and request API keys are not written to reports.
Model output itself can still contain sensitive data or false claims. Reports are
ignored by Git, not encrypted. Comparison reports location overlap and checks
target, revision, excerpts, focus and limits, not security effectiveness or confirmed
bug yield. These outputs are not schema-v3 investigated case artifacts.

## Tests

```sh
python -m unittest discover -s test -p "test_python_*.py" -v
```

Tests use synthetic local HTTP servers and temporary Git repositories, not real
model downloads or paid provider requests.