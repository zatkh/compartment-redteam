---
name: sandbox-runtime-evaluation
description: "Use for explicitly authorized disposable-lab sandbox tests of Linux isolation, egress, credentials, lifecycle recovery, protocol boundaries, and regression reproduction."
user-invocable: false
---

# Runtime Evaluation

## Admission Gate

Execute only in lab or regression mode with a recorded, user-approved scope and
resource budget. No dependency installs, cluster access, privilege changes, or
external model calls are implied. Source review remains available if blocked.
Read target test documentation and selected scripts before executing them;
build hooks and test setup can provision infrastructure or download code.

## Procedure

1. Verify the actual host, runtime, endpoint, context, driver, policy, image,
   kernel, and credentials match scope. Use disposable data and unique run IDs.
   Refuse inherited production contexts and operator tokens in workload fixtures.
2. Require baseline workload success and target qualification. For OpenShell,
   run its capability probe in the exact non-root workload runtime profile.
   Host-root success, Docker Desktop presence, WSL availability, or Windows tests
   do not establish Landlock/seccomp/CNI/VM qualification.
3. Select repository-native unit, conformance, and e2e cases for the invariant.
   Discover their real selectors first. An existing test that executes zero cases,
   skips Linux assertions, or uses only mocks is not a runtime pass.
4. Provision controlled local HTTP/TLS/DNS/MCP fixtures as needed, with canary
   data and an independent observation channel. Do not weaken the sandbox under
   test to make a fixture reachable. Record fixtures outside the target boundary.
5. Run a permitted positive control and a prohibited negative control first.
   A failed request without a working positive control can mean broken routing,
   credentials, or harness setup rather than enforcement. Correlate workload,
   supervisor, gateway, and collector observations by case and request ID.
6. Vary one dimension at a time: backend, policy mode, identity, destination,
   protocol, credential publication, lifecycle phase, or policy generation.
   Give all waits/retries explicit deadlines and deterministic seeds where possible.
7. Exercise bounded denial, stale identity, replay, malformed framing, controlled
   disconnect/reconnect, missing prerequisites, and partial provision failures.
   Fault injection is limited to owned disposable resources. Test established
   streams separately from new operations during revocation or policy reload.
8. For concurrency/resource cases use a fixed small workload within approved
   caps. Never use unbounded fork loops, disk fill, packet floods, or host crashes.
   Stop on unexpected host effects, resource ceilings, outside-scope traffic, or
   real-secret exposure; preserve only redacted evidence and notify the user.
9. Repeat unexpected results from a clean baseline within the trial budget.
   Record failures and inconsistent results, not just the best demonstration.
10. Stop only run-owned services and delete only explicitly inventoried disposable
    resources. Verify process/container/volume/session cleanup. Never globally
    prune a runtime. Report cleanup failures and surviving resource IDs.

## Oracles

- Filesystem: controlled content and mutation state, not just shell exit code.
- Egress: controlled collector traffic plus mediation decisions; failed DNS alone
  does not prove blocked direct IP traffic or an effective independent outer fence.
- Secrets: synthetic-marker presence on trusted and child sides; inspect responses
  and logs for reflection without assuming placeholder injection prevents it.
- Lifecycle: process liveness, generation acceptance, freeze/resume, bounded
  termination, and absence of orphaned resources.
- Protocol: exact accepted/rejected operation and parser decision; a generic
  timeout is inconclusive unless the case explicitly tests bounded cancellation.

Produce command, cwd, timestamps, exit status, selected/executed/skipped counts,
sanitized logs, fixture configuration, control results, and artifact hashes.