---
name: sandbox-process-isolation
description: "Use for shared-kernel process jails and OS-policy sandboxes (nsjail, bubblewrap, sandbox-runtime, OpenShell's Linux supervisor, container launch paths): namespaces, mount construction, seccomp, capabilities, cgroups, Landlock, Seatbelt, Windows user/WFP isolation, inherited descriptors and proxy-based egress."
user-invocable: false
---

# Process Isolation Assurance

The sandboxed process shares the host kernel. Isolation is the sum of the
setup steps the tool performs and the policy its caller supplies. Separate the
tool's own defects from caller-policy hazards and from kernel trust assumptions.

Knowledge base: use sections 2 and 3 of the [hunt playbooks](../sandbox-vuln-kb/reference/hunt-playbooks.md)
and seed variants for the `config-file`, `writable-root`, `command-allowlist`,
`privileged-local-service`, `syscall`, `procfs-mount`, `io-uring` and
`egress-proxy` interfaces. Most published local agent-sandbox CVEs are logic
bugs in families PI-10 to PI-13, not weak isolation primitives.

## Source Map

1. **Setup order**: the exact sequence of namespace creation, UID/GID mapping,
   mount construction, root switch (pivot_root or chroot), capability drop,
   `no_new_privs`, seccomp, Landlock and exec. Note every failure path and
   whether setup errors abort or continue.
2. **Mounts**: bind sources, read-only and remount handling, propagation
   (private versus shared), `/proc`, `/sys` and `/dev` exposure, tmpfs limits,
   symlink and race handling when creating mount points.
3. **Identity and privilege**: setuid or privileged helpers, user namespaces,
   retained capabilities, and what the caller can request.
4. **Syscall filtering**: policy source and language, default action, argument
   filters, architecture checks, and user-notification supervisors.
5. **Descriptors and IPC**: inherited file descriptors, terminals, sockets
   passed in, and abstract Unix sockets reachable through a shared network
   namespace.
6. **Resource limits**: cgroups v1/v2, rlimits, PID limits and time limits.
7. **Non-Linux backends**: macOS Seatbelt profile generation and escaping,
   Windows local-user, ACL and WFP rules, and features silently unavailable on
   a platform.
8. **Proxy-based egress**: how traffic is forced through the proxy, domain and
   IP matching, DNS handling, CONNECT, TLS interception keys, and what happens
   when the proxy is unreachable.

## Case Families

| Family | Invariant to test | Typical oracle |
|---|---|---|
| PI-01 Setup failure | Any failed isolation step prevents the workload from running. | Source error paths; forced-failure test in a lab. |
| PI-02 Mount escape | Denied paths and canaries stay unreadable and unmodified, including via symlinks and renames. | Canary content and mutation state. |
| PI-03 Privilege | The workload cannot regain capabilities or execute setuid binaries with privilege. | Capability sets and `no_new_privs` in the child. |
| PI-04 Syscall filter | Denied syscalls fail on all supported architectures and ABIs. | Native seccomp tests; errno and audit. |
| PI-05 Descriptor leaks | No unintended host descriptors or sockets are reachable inside. | Descriptor listing in the child. |
| PI-06 Egress | Direct connections bypassing the proxy fail; matching rules are precise. | Controlled collector receives nothing for denied cases. |
| PI-07 Resources | PID, memory and time limits stop runaway workloads. | Bounded fork and allocation tests within approved caps. |
| PI-08 Platform gaps | Unsupported controls on a platform are rejected or reported, not silently skipped. | Per-OS capability matrix and warnings. |
| PI-09 Policy hazards | Dangerous caller policies (broad binds, retained caps, host network) are distinguishable from tool defects. | Documented caller responsibility versus defaults. |
| PI-10 Host-executed files | Nothing the sandboxed process can write (agent configs, MCP manifests, editor settings, `.git/hooks`, `.env`, task files) is later read or executed by the unsandboxed host. | List every path the host reads after a session; check write access to each. |
| PI-11 Writable root | The writable root is fixed before the workload runs and cannot be widened through a chosen working directory, symlinks or case folding. | Root-resolution source; symlink and case variants. |
| PI-12 Approved commands | Pre-approved commands cannot take attacker-controlled arguments that execute code (for example `-exec`, `--pre`, `-x`, chained shell built-ins). | Argument grammar of each approved command. |
| PI-13 Privileged local services | Container engines, model runners, agent endpoints and metadata credentials are unreachable from inside. | Reachable sockets and ports from inside the sandbox. |

## Rules

- Kernel vulnerabilities are a shared-kernel trust assumption. Report reachable
  attack surface (for example user namespaces or allowed syscalls), not a
  live kernel exploit.
- A tool that documents itself as a construction kit (for example bubblewrap)
  places policy on the caller. Report weak caller policies against the caller.
- Domain matching, glob and regex logic is a common source of precise,
  source-provable findings. Test exact boundary strings in unit tests only in an
  approved lab; otherwise reason from source with concrete inputs.
