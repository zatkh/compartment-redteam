---
name: sandbox-lifecycle-and-pool-security
user-invocable: false
description: >
  Hunt bugs that appear only across a sandbox's lifetime: cloning from templates, snapshot and restore,
  pause and resume, warm-pool check-out and check-in, reset between users, teardown and template updates.
  Checks uniqueness (entropy, keys, tokens, identifiers), residue between users or tenants (files, memory,
  GPU memory, credentials), memory shared between clones, policy and identity re-binding after restore,
  stale trust in long-lived sandboxes, rollback, snapshot-file integrity and pool claim races. Use it for
  any platform that advertises fast start, fork, pause/resume or pooling. Do NOT use it for a single boot's
  device or syscall surface (vm-hypervisor-security, process-container-sandbox-security) or for the API
  authorisation of sandbox ids (control-plane-tenancy-isolation).
---

# Sandbox lifecycle and pool security

Authorised research only, on platforms you own or are permitted to test. Use test tenants and synthetic
secrets; never read another real tenant's residue.

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `sandbox-lifecycle-and-pool-security.internal.md` from it.

## 1. Scope and mental model

Fast start is now a headline feature, and every speed trick is a lifecycle operation that crosses the
boundary: the platform copies, shares, freezes or recycles state that was assumed to belong to exactly one
sandbox at one time. Six invariants cover the field:

| Invariant | Breaks when | Class (compartment_model.yaml) |
|---|---|---|
| U1 Uniqueness | the same RNG state, keys, tokens or ids run twice | `L2` snapshot, clone and fork uniqueness |
| U2 No residue | data of user A is visible to user B after reuse | `L4` teardown residue and stale authority; `O3` residue and padding leakage |
| U3 No sharing between clones | clones share memory pages or caches | `S1` microarchitectural leakage, `O4` uncontrolled channel |
| U4 Policy re-binding | restored or cloned sandboxes keep the old network identity, rules or credentials | `P4` misconfiguration, `A3` delegation and revocation |
| U5 Freshness of trust | long-lived sandboxes keep stale trust stores, software or revoked authority | `L3` sealing, rollback and persistence; `L4` |
| U6 Trusted lifecycle inputs | snapshot, memory or template files are tampered with or leaked | `G1` shape on restore, `P5` |

Ownership races in pools (two claimers, release during deletion) add `G3` order and state machine.

## 2. Attack surface map

| Operation | Untrusted party | Invariants | Public evidence |
|---|---|---|---|
| Snapshot and resume, more than once | any clone | U1 | Firecracker calls resuming the same state more than once insecure without a uniqueness mechanism, and gives secure and insecure usage examples [1]; Linux RNG state is duplicated when a VM is checkpointed and restored or forked [2]; Ristenpart and Yilek (NDSS 2010) on VM reset vulnerabilities [3]; Whirlwind (IEEE S&P 2014) showed the Linux RNG producing the same bits on each resume from one snapshot [4]; AWS documents uniqueness requirements for snapshot-started functions [5] |
| Generation-id signalling | guest | U1 | VMGenID exposes a random id that changes on resume; Linux reseeds its PRNG from it since 5.18 [1][6] |
| Clone from a template VM | co-tenant clones | U3 | Kata VM templating shares initramfs, kernel and agent memory read-only and, per its docs, cannot avoid cross-VM side channels such as CVE-2015-2877 (KSM) [7] |
| Pool reuse across users | next user | U2 | LeftoverLocals (CVE-2023-4969): data left in GPU local memory by another process, readable across process or container boundaries [8][9]; CWE-226 [10] |
| Snapshot and template files at rest and in transit | host-side or storage attacker | U6 | Firecracker trusts snapshot files, checks only a 64-bit CRC on the state file, and asks integrators to authenticate and encrypt snapshot files when moving them [1] |
| Template or image update | n/a (operator lag) | U5 | after an intermediate-CA compromise Docker rebuilt sandbox templates and noted that updating the CLI does not update existing sandboxes [11] |
| Warm-pool claim and release | concurrent clients | U2, `G3` | Kubernetes agent-sandbox models `SandboxTemplate`, `SandboxWarmPool` and `SandboxClaim` [12]: the claim is the ownership transfer to test |
| Restore after network change | other sandboxes | U4 | Firecracker does not guarantee guest network connectivity after resume and documents separate guidance for clone networking [1] |

## 3. Hunt checklist

1. **List lifecycle operations** the platform exposes or uses internally (fork, clone, snapshot, resume, pause,
   migrate, pool claim, check-in, reset, delete, template refresh). Mark the ones used for speed.
2. **Clone-twice-and-diff (U1).** From one snapshot start two sandboxes; compare first RNG outputs, TLS session
   keys, SSH host keys, machine and boot ids, tokens, UUID generators and TCP sequence numbers. Check whether a
   generation id is exposed and whether user-space libraries with their own RNG state reseed too.
3. **Recycle-and-inspect (U2).** As test user A, leave canaries (files in every writable path, environment,
   processes, sockets, cached credentials, browser profiles, package caches, GPU buffers); release; claim as
   test user B; search. Repeat with crash, timeout and forced-kill releases, since reset code often handles only
   the clean path.
4. **Shared pages between clones (U3).** If clones share memory (templating, copy-on-write snapshots, page
   deduplication), check whether tenants of different trust share a template and hand off to
   hardware-side-channel-fault for timing tests.
5. **Policy and identity after restore (U4).** Diff egress rules, IP/MAC, firewall identity, cgroup limits,
   seccomp/Landlock state and injected credentials before snapshot and after restore. Check that mediators
   (out-of-sandbox-mediators) re-bind identity when an address or slot is reused.
6. **Rollback (U5).** Restore an older snapshot after a credential rotation, revocation or security update. Does
   revoked authority come back? Does a long-lived sandbox still trust a removed CA [11]?
7. **Lifecycle inputs (U6).** Where are snapshot, memory and disk files stored, who can write them, are they
   authenticated and encrypted at rest and in transit [1]? Feed malformed snapshot/state files to the restore
   path (boundary-fuzzing); QEMU treats migration streams as an untrusted network protocol unless its guidance
   is followed [13].
8. **Pool ownership (G3).** Two clients claim concurrently; release during deletion; claim a sandbox being reset;
   reuse a claim token after release. Oracle: two owners, or an owner of a dirty sandbox.
9. **Account- or session-based isolation.** Where a fresh OS account or session per execution is the boundary,
   it separates identity, not the kernel: check per-account state is really new and machine-wide state
   (services, scheduled tasks, temp folders, shared caches) is clean (`L4`, category `process`).

## 4. Tools and harnesses

| Tool | Use | Source |
|---|---|---|
| Firecracker snapshot API | reproducible clone and restore tests | [1] |
| VMGenID | check the guest sees a new generation id on every resume | [6] |
| LeftoverLocals PoC methodology | model for GPU residue tests across processes and containers | [8] |
| Kubernetes agent-sandbox | open warm-pool and claim implementation to test pool races | [12] |

## 5. Severity notes (CBSS v0.2)

- U1 failures are `L2`; `OL` depends on what repeats (keys or tokens: `A`; nonces in a protocol that then fails
  open: up to `C`). `F` is the number of clones from one snapshot (often a whole pool: `F:2` to `F:3`).
- U2 across tenants is `A4`/`L4` with `F:2` or more and `DIR:LAT`.
- U5 rollback that restores revoked authority is `L3`, `PS:P`.
- Vendor statements that an operation is insecure when used a certain way [1] make the misuse an integrator's
  `P4`, not a VMM bug; score the platform that misused it.

## 6. Public case studies

1. Firecracker snapshot security and uniqueness guidance with secure and insecure examples [1].
2. Whirlwind: identical RNG output after resuming from the same snapshot [4]; VM reset vulnerabilities [3].
3. LeftoverLocals, GPU local-memory residue across processes and containers (CVE-2023-4969) [8][9].
4. Kata VM templating and its documented cross-VM side-channel limitation [7].
5. Docker Sandboxes CA compromise: template rebuild does not reach existing sandboxes [11].

## 7. Hand-offs

- Mediator identity after recycle: **out-of-sandbox-mediators**; claim authorisation: **control-plane-tenancy-isolation**.
- Timing tests on shared pages: **hardware-side-channel-fault**; malformed snapshot files: **boundary-fuzzing**.
- Clone uniqueness in TEEs (sealing, monotonic counters): **tee-security** and **firmware-boot-attestation-chain**.
- Scoring: **severity-triage-cbss**.

## 8. Sources

1. Firecracker snapshot support: https://raw.githubusercontent.com/firecracker-microvm/firecracker/main/docs/snapshotting/snapshot-support.md
2. LWN, random numbers and virtual-machine forks: https://lwn.net/Articles/887207/
3. Ristenpart and Yilek, NDSS 2010: https://www.ndss-symposium.org/ndss2010/when-good-randomness-goes-bad-virtual-machine-reset-vulnerabilities-and-hedging-deployed/
4. Everspaugh et al., Whirlwind (IEEE S&P 2014): https://www.ieee-security.org/TC/SP2014/papers/Not-So-RandomNumbersinVirtualizedLinuxandtheWhirlwindRNG.pdf
5. AWS Lambda SnapStart uniqueness: https://docs.aws.amazon.com/lambda/latest/dg/snapstart-uniqueness.html
6. Virtual machine generation identifier: https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/virtual-machine-generation-identifier
7. Kata VM templating: https://github.com/kata-containers/kata-containers/blob/main/docs/how-to/what-is-vm-templating-and-how-do-I-use-it.md
8. Trail of Bits, LeftoverLocals: https://blog.trailofbits.com/2024/01/16/leftoverlocals-listening-to-llm-responses-through-leaked-gpu-local-memory/
9. NVD CVE-2023-4969: https://nvd.nist.gov/vuln/detail/CVE-2023-4969
10. CWE-226: https://cwe.mitre.org/data/definitions/226.html
11. Docker security announcements: https://docs.docker.com/security/security-announcements/
12. Kubernetes agent-sandbox: https://github.com/kubernetes-sigs/agent-sandbox
13. QEMU security: https://www.qemu.org/docs/master/system/security.html
