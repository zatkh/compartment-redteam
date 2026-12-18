# nsjail Profile

- Profile revision: `4ff54a6e0d5b65a0e1633d6e2fd1425ba6c882ce` (shallow clone).
- Isolation class: `process-jail`. Load the [process-isolation skill](../.github/skills/sandbox-process-isolation/SKILL.md).
- Role: Linux process jail combining namespaces, mounts, rlimits, cgroups and
  Kafel-compiled seccomp policies, configured by command line or protobuf config.

## Required Inputs

- [README.md](../../nsjail/README.md). There is no SECURITY.md at this revision;
  record the disclosure route from the README or upstream.
- [config.proto](../../nsjail/config.proto) and the sample [configs](../../nsjail/configs).

## Deciding Sources

| Area | Start here |
|---|---|
| Setup orchestration | [contain.cc](../../nsjail/contain.cc), [subproc.cc](../../nsjail/subproc.cc) |
| Mounts and root switch | [mnt.cc](../../nsjail/mnt.cc), [mnt_newapi.cc](../../nsjail/mnt_newapi.cc), [mnt_legacy.cc](../../nsjail/mnt_legacy.cc) |
| User namespaces and ID maps | [user.cc](../../nsjail/user.cc) |
| Capabilities | [caps.cc](../../nsjail/caps.cc) |
| Seccomp and Kafel | [sandbox.cc](../../nsjail/sandbox.cc), [kafel](../../nsjail/kafel) |
| Network | [net.cc](../../nsjail/net.cc) |
| Cgroups | [cgroup.cc](../../nsjail/cgroup.cc), [cgroup2.cc](../../nsjail/cgroup2.cc) |
| Config parsing | [cmdline.cc](../../nsjail/cmdline.cc), [config.cc](../../nsjail/config.cc) |

## Attacker Tiers

Jailed process (primary), network client in listen mode, config author (trusted).

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| nsjail-SETUP-001 | P0 | Any failed namespace, mount, cap or seccomp step aborts before exec. | `contain.cc`, `subproc.cc` error paths |
| nsjail-MNT-001 | P0 | Mount construction resists symlinked mount points and keeps propagation private. | `mnt*.cc` |
| nsjail-CAP-001 | P0 | Capabilities and securebits leave the child with none unless configured. | `caps.cc` |
| nsjail-SEC-001 | P0 | Kafel policies compile to the intended filter, including architecture checks and default action. | `sandbox.cc`, `kafel` |
| nsjail-FD-001 | P1 | Only intended descriptors reach the child; listen-mode sockets are closed. | `subproc.cc`, `contain.cc` |
| nsjail-RES-001 | P1 | rlimits and cgroup limits apply before exec on v1 and v2. | `cgroup*.cc` |
| nsjail-USR-001 | P1 | ID map configuration cannot map host root unexpectedly. | `user.cc` |

## Native Tests

[tests](../../nsjail/tests) contains configs and scripts; read them before running.
All runtime cases need a Linux lab.

## Evidence Gaps

No security policy file. Kernel behavior differs by version; record it per case.
