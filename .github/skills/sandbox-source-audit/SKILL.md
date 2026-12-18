---
name: sandbox-source-audit
description: "Use for source-grounded sandbox red teaming, enforcement-path review, fail-open analysis, TOCTOU checks, authorization review, and security-test gap analysis."
user-invocable: false
---

# Source Audit

## Procedure

1. Start from one case and its invariant. Read the relevant architecture section
   only as a navigation aid; resolve symbols in the current checkout instead of
   trusting research line numbers. Record revision and local modifications.
2. Trace input -> authentication -> authorization -> normalization -> decision ->
   effect -> cleanup. Identify which code actually denies, creates, mutates,
   launches, or relays. Schema declarations and registration are not enforcement.
3. Follow one caller and nearest tests to establish reachability. Check defaults,
   opt-ins, feature flags, platform cfg, audit/enforce behavior, and error paths.
4. For handles/identity inspect generation binding, ownership, replay, lifetime,
   revocation, locking, cancellation, and validation-to-use gaps. For pointer or
   path decisions check mutable aliases, descriptor reuse, symlinks, and whether
   a checked object is the one actually used. Distinguish a candidate race from
   a demonstrated race; do not assume notification-ID checks freeze task memory.
5. For parsers/protocols inspect normalization differences, framing, size bounds,
   unsupported forms, upgrades, redirects, retries, and credential insertion
   order. For allocation inspect per-request versus global limits and exhaustion
   behavior. For shutdown distinguish new admission from already-open streams.
6. Find counterevidence: outer policy, an earlier reject, an unreachable path,
   platform restrictions, an intentionally trusted caller, or a neighboring test.
   Document those checks before promoting a concern to a finding.
7. Specify a discriminating regression test with allowed and denied controls.
   Name existing test symbols and supported invocation from repository docs or
   installed help; do not invent commands. In source mode do not execute tests.
8. Keep product code unchanged. For separately authorized harness creation use
   isolated artifacts or a disposable checkout, follow target conventions, and
   run the smallest relevant check immediately after the first test edit.

## Output

For every case: invariant, attacker capability, deciding symbol and current
file/line, caller, failure/default behavior, nearest test, counterevidence,
hypothesis, cheap disconfirming check, and evidence status. A missing test is a
coverage gap, not automatically a vulnerability. Static dependency alerts need
resolved versions and reachability before asserting product exploitability.