---
name: process-container-sandbox-security
user-invocable: false
description: >
  Hunt logical and systematic escapes from OS-process and container sandboxes that share one kernel
  (category process, archetype Contain, direction OUT/DEP/LAT): Linux namespaces, cgroups, seccomp,
  Landlock, LSMs, container runtimes (runc and OCI hooks), gVisor's user-space kernel, Kubernetes pod
  security and control planes, and Windows AppContainer (public Microsoft Learn only). Focus on
  file-descriptor and path provenance, procfs/sysfs, symlink races, policy translation and privileged
  deputies. Use it when untrusted code runs as a process under a shared kernel. Do NOT use it for
  hardware-VM boundaries (vm-hypervisor-security), browser renderer sandboxes specifically
  (browser-sandbox-security), interpreter/Wasm/eBPF sandboxes (language-runtime-sandbox-security), or
  AI-agent harness logic (ai-agent-sandbox-security, which reuses this skill for the substrate).
---

# Process and container sandbox security

Authorised research only: use hosts, clusters and builds you own or are permitted to test; never
production tenants. Report through coordinated disclosure. No weaponised exploit code here.

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `process-container-sandbox-security.internal.md` from it.

## 1. Scope and mental model

| Model field | Value | Note |
|---|---|---|
| Category | `process` | one shared kernel mediates; includes gVisor and the control planes that configure sandboxes |
| Archetype | `C` Contain | host and runtime are more privileged than the sandboxed process |
| Directions | `OUT` (to host), `DEP` (a privileged runtime, daemon or hook acts for the attacker), `LAT` (peer containers, cross-tenant control plane) | |
| Families | `process-container-runtime`, `process-namespace-sandbox`, `process-orchestrator`, `process-browser-renderer` (hand off), `process-ai-agent-sandbox` (hand off) | |
| Dominant classes | `G2` reference provenance (fd/path not owned by sender), `O1` TOCTOU/symlink races, `A1` confused deputy (runtime acting in host context), `P1` incomplete mediation (alternate syscall paths), `P4` misconfiguration (privileged pods, broad mounts), `P5` kernel bug | |

Mental model: the kernel is shared, so the boundary is the sum of (a) the kernel's whole reachable surface
minus filters, and (b) every privileged helper that touches container-controlled objects on the host's
behalf. gVisor's own README states the problem: with one shared kernel, a single vulnerability can be a
container escape [17]. Seccomp is explicitly not a sandbox on its own; it reduces kernel surface and is
meant to be combined with other mechanisms [2]. The highest-yield logic bugs are in (b): a runtime
running as host root that follows a path, fd or `/proc` entry the container influenced.

## 2. Attack surface map

| Interface | Untrusted side | Typical bug classes | Public example |
|---|---|---|---|
| Runtime exec/init path, `/proc/self/exe`, inherited fds | container process or image | `G2`, `A1`, `O1` | CVE-2019-5736: runc host binary overwritten via `/proc/self/exe` fd mishandling [4] |
| Runtime working directory and leaked fds | image config, `runc exec` caller | `G2`, `L4` | CVE-2024-21626 "Leaky Vessels": leaked internal fd let a new process start with a host cwd, in runc <= 1.1.11 [5][6] |
| Mount setup, procfs/sysfs writes, masked paths | container-controlled symlinks | `O1`, `G2` | runc 2025 mount/procfs symlink races (KB `CVE-2025-31133`, `CVE-2025-52565`, `CVE-2025-52881`) [unverified link; see KB] |
| OCI/CDI hooks (GPU toolkits) | image env and mounts | `A1`, `O1` | NVIDIA Container Toolkit TOCTOU and hook-env injection (KB `CVE-2024-0132`, `CVE-2025-23266`) [unverified link; see KB] |
| cgroup interfaces | root in container | `A1`, `P1` | CVE-2022-0492: cgroup v1 `release_agent` let attackers bypass namespace isolation; listed in CISA KEV [7] |
| Syscall surface behind seccomp | any process | `P1`, `P5` | seccomp filters do not dereference pointers, so pointer arguments cannot be filtered by content [2] |
| Landlock rulesets | sandboxed process | `P1`, `P4` | rights unknown to an older kernel ABI are not enforced in best-effort mode [3] |
| eBPF (if reachable) | process with BPF access | `P5` | CVE-2023-2163 verifier pruning bug usable for LPE and container escape [24] |
| Privileged local daemons and sockets | container | `A1`, `P4` | CVE-2025-9074: Docker Engine API reachable from containers, with or without ECI [16] |
| gVisor Sentry and Gofer | sandboxed app | `I1` in Sentry, `P1` | gVisor intercepts syscalls in a user-space kernel and restricts its own host syscalls [8] |
| Kubernetes pod spec | workload author | `P4` | Pod Security Standards define Privileged, Baseline and Restricted profiles [10] |
| Container deployment API | anyone with API access | `P4`, `A4` | ATT&CK T1610 Deploy Container, T1611 Escape to Host [11][12] |
| Windows AppContainer | low-privilege app | `G5`, `A1` (brokers) | AppContainer isolates by capabilities, object namespace, file, registry and network [9] |

## 3. Hunt checklist

1. **Provenance audit of every host-side path open.** For each runtime/daemon/hook operation on a path
   inside the container rootfs or `/proc/<container-pid>`, record: who chose the path, is it opened with
   `openat2` + `RESOLVE_IN_ROOT`/`RESOLVE_BENEATH`/`RESOLVE_NO_MAGICLINKS`, or by string [13]? The man page
   notes /proc magic links may refer to objects outside the container [13]. Confirm: symlink swap in a
   loop from inside the container during `run`/`exec`. Class `G2`/`O1`.
2. **Leaked fds and cwd.** Enumerate fds open in the runtime when it `exec`s the container process
   (`ls -l /proc/self/fd` as the first container instruction; `O_CLOEXEC` audit). Leaky Vessels came from
   an internal fd leak [5]. Class `G2`/`L4`.
3. **`/proc/self/exe` and re-exec.** Check whether any host binary is reachable writable through
   `/proc/<pid>/exe` or a re-entered runtime (CVE-2019-5736 pattern) [4]. Class `A1`.
4. **Hooks and helpers.** For OCI/CDI hooks: environment sanitised? mounts resolved before or after the
   container can race them? Run as host root? Class `A1`/`O1`.
5. **Namespace coverage.** List which of the eight namespace types (cgroup, IPC, network, mount, PID,
   time, user, UTS) are unshared [1]. A shared one is a direct `LAT`/`OUT` channel; user namespaces change
   which capabilities are "root" [1]. Tool: `lsns`, `/proc/<pid>/ns`.
6. **Seccomp completeness.** Dump the live filter; check architecture/ABI checks, alternate syscall
   numbers, and syscalls that do the same thing as a denied one. Seccomp cannot filter on pointed-to data
   [2]. If `SECCOMP_RET_USER_NOTIF` is used, the supervisor must treat target memory as racy [2]. Class `P1`.
7. **Landlock ABI drift.** Compare the ruleset's handled rights with the kernel's ABI version; best-effort
   mode silently drops unsupported rights [3]. Class `P4` (`TM:G` if undocumented to users).
8. **cgroups and kernel interfaces.** Can the container write any host-effective cgroup or kernel knob
   (`release_agent`, `core_pattern`-style handlers, sysfs)? CVE-2022-0492 is the archetype [7]. Class `A1`.
9. **Privileged sockets.** Scan from inside for container-engine APIs, metadata services and local agents;
   CVE-2025-9074 shows the subnet path matters, not only the Unix socket [16]. Class `A1`/`P4`.
10. **Pod and deployment policy.** Diff each workload against Restricted [10]: privileged, host
    namespaces, hostPath, added capabilities, `allowPrivilegeEscalation`, seccomp profile. Treat any
    allowed deviation as `P4`; chain with T1611 techniques [11]. Tool: admission dry-run.
11. **gVisor.** Target the Sentry's syscall implementations (`I1` that stays inside the sandbox) and
    the paths that still reach the host: Gofer file access, host syscalls allowed to the Sentry, device
    proxies such as GPU [8][17]. An escape needs Sentry compromise plus a host-kernel or Gofer bug
    (`CX:1` unless chained). gVisor's SECURITY.md says experimental features are out of CVE scope [17].
12. **Windows AppContainer (public docs).** Map capabilities granted to the AppContainer and the
    brokers it can call; look for brokers that act on caller-named objects without impersonation or
    capability checks [9]. Class `A1`/`G5`.
13. **Kernel surface.** Fuzz kernel paths reachable under the actual filter with syzkaller and
    restricted syzlang descriptions [14][15]; report per the kernel process [18].

## 4. Tools and harnesses

| Tool | Link | Good for | Licence |
|---|---|---|---|
| syzkaller + syzlang | [14][15] | kernel syscalls reachable from the sandbox profile | see repo |
| Buzzer | [23] | eBPF verifier logic bugs (container-escape relevant) | see repo |
| `openat2` resolve flags (reference behaviour) | [13] | writing safe path resolution and race oracles | - |
| gVisor (runsc) | [17][8] | comparison target; user-space kernel | Apache-2.0 [17] |
| Kubernetes PSS profiles | [10] | policy diffing | - |
| ATT&CK T1610/T1611 | [11][12] | chaining and detection mapping | - |
| KB tools | `sandbox-vuln-kb` skill | `kbq.py surface`, `kbq.py variants CVE-2024-21626` | - |

## 5. Severity notes (CBSS v0.2)

- Vector: `CBSS:0.2/CAT:process/ARC:C/...`. Runtime-as-deputy bugs are `CLS:A1` or `G2` with `CH:O`
  (shared file/fd) or `CH:G` (runtime API).
- `OL:C` at `F:3` when the result is host root (every container on the node). `F:4` only if a fleet
  control plane is reached (e.g. cluster-admin credentials on every node).
- `CD`: a user namespace with unprivileged mapping, a VM around the node (Kata-style), or gVisor beneath
  the container each count as a remaining layer if they still hold after the exploit.
- `AP`: "malicious image" or "attacker runs code in the container" is baseline (`B`) for container
  platforms that run untrusted images; needing `runc exec` by an operator is `U` (CVE-2024-21626 attack 2
  needs an exec [5]).
- `TM`: kernel bugs reachable despite a documented seccomp/Landlock policy are in-model; behaviour the
  docs disclaim (seccomp is not a sandbox alone [2]; experimental gVisor features [17]) lowers `TM`.
- `BR`: `P` for runc/kernel/gVisor; `F` for a toolkit/hook used by many platforms; `I` for one cluster's
  misconfigured PSS (`P4`).

## 6. Public case studies

1. CVE-2019-5736: runc binary overwrite through `/proc/self/exe` [4].
2. CVE-2024-21626 / GHSA-xr7r-f8xq-vfvv (Leaky Vessels): fd leak to host cwd and host binary overwrite
   variants [5][6].
3. CVE-2022-0492: cgroup v1 `release_agent` namespace bypass, in CISA KEV [7].
4. CVE-2025-9074: Docker Engine API reachable from containers via the Docker subnet [16].
5. CVE-2023-2163: eBPF verifier pruning bug, LPE and container escape [24].
6. runc 2025 procfs/mount symlink races (KB `CVE-2025-31133` family) [unverified link; see KB].
7. NVIDIA Container Toolkit TOCTOU and hook-env (KB `CVE-2024-0132`, `CVE-2025-23266`) [unverified link; see KB].
8. Kata 2020 two-layer chain (KB `CVE-2020-2023`) [unverified link; see KB].

## 7. Hand-offs

- VM-backed containers and microVM helpers: **vm-hypervisor-security**.
- Chromium renderer sandbox (`process-browser-renderer`): **browser-sandbox-security**.
- Agent sandboxes and config-file trust on developer machines: **ai-agent-sandbox-security**.
- eBPF verifier as a language sandbox: **language-runtime-sandbox-security**.
- Race and state modelling: **formal-modelling-for-boundaries**; harnesses: **boundary-fuzzing**;
  siblings of a runc/toolkit CVE: **variant-analysis**; scoring: **severity-triage-cbss**;
  disclosure and patch review: **disclosure-patch-review**; interface inventory: **trust-boundary-interface-audit**.
- One policy over several enforcers (Seatbelt, bubblewrap, Landlock, AppContainer, containers):
  **multi-backend-sandbox-policy**; account- or session-based isolation and pooled reuse:
  **sandbox-lifecycle-and-pool-security**.

## 8. Sources

1. namespaces(7): https://man7.org/linux/man-pages/man7/namespaces.7.html
2. Seccomp BPF (kernel docs): https://docs.kernel.org/userspace-api/seccomp_filter.html
3. Landlock (kernel docs): https://docs.kernel.org/userspace-api/landlock.html
4. CVE-2019-5736: https://nvd.nist.gov/vuln/detail/CVE-2019-5736
5. CVE-2024-21626: https://nvd.nist.gov/vuln/detail/CVE-2024-21626
6. GHSA-xr7r-f8xq-vfvv (Leaky Vessels): https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv
7. CVE-2022-0492: https://nvd.nist.gov/vuln/detail/CVE-2022-0492
8. gVisor security model: https://gvisor.dev/docs/architecture_guide/security/
9. AppContainer isolation (Microsoft Learn): https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation
10. Kubernetes Pod Security Standards: https://kubernetes.io/docs/concepts/security/pod-security-standards/
11. MITRE ATT&CK T1611 Escape to Host: https://attack.mitre.org/techniques/T1611/
12. MITRE ATT&CK T1610 Deploy Container: https://attack.mitre.org/techniques/T1610/
13. openat2(2): https://man7.org/linux/man-pages/man2/openat2.2.html
14. syzkaller: https://github.com/google/syzkaller
15. syzlang: https://github.com/google/syzkaller/blob/master/docs/syscall_descriptions.md
16. CVE-2025-9074: https://nvd.nist.gov/vuln/detail/CVE-2025-9074
17. gVisor repository (README, SECURITY.md): https://github.com/google/gvisor
18. Linux kernel security bugs: https://docs.kernel.org/process/security-bugs.html
19. CWE-367 TOCTOU: https://cwe.mitre.org/data/definitions/367.html
20. CWE-441 Unintended proxy or intermediary (confused deputy): https://cwe.mitre.org/data/definitions/441.html
21. CWE-226 Sensitive information in resource not removed before reuse: https://cwe.mitre.org/data/definitions/226.html
22. eBPF verifier: https://docs.kernel.org/bpf/verifier.html
23. Buzzer: https://github.com/google/buzzer
24. CVE-2023-2163 deep dive (Google Bug Hunters): https://bughunters.google.com/blog/a-deep-dive-into-cve-2023-2163-how-we-found-and-fixed-an-ebpf-linux-kernel-vulnerability

CWE mapping for reports: races -> [19]; runtime acting for the container -> [20]; leaked fds/residue -> [21].
eBPF verifier internals for item 6/eBPF surface: [22].
