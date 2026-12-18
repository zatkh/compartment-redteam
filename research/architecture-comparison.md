# Cross-Target Sandbox Architecture Comparison

Research input for the campaign agent. It compares the 21 local sandbox
repositories by isolation model, host interface, trust boundaries, backends,
hardware and common risk patterns. It was written from source and docs at the
revisions in the [target catalog](../targets/catalog.md). Treat every row as a
claim to re-verify at the current checkout, not as an assessment result.

## 1. Isolation Classes

| Class | Targets | What isolates the workload | Primary host interface |
|---|---|---|---|
| VMM | firecracker, cloud-hypervisor | Hardware virtualization; small device model; jailer or caller confinement | KVM/MSHV ioctls, virtio queues, MMIO/PIO exits |
| Hypervisor library | libkrun, hyperlight | Hardware virtualization inside the caller's process | KVM/HVF/WHP/MSHV; shared memory and host-function calls |
| microVM platform | microsandbox, e2b-runtime | A VMM plus control plane, networking and storage | VMM below; REST/gRPC/SDK above; in-VM agent |
| VM container runtime | kata-containers | One VM per pod, guest agent over ttRPC | Hypervisor of choice; agent RPC; shared filesystem |
| Userspace kernel | gvisor | Emulated Linux kernel, host seccomp as second layer | Trapped syscalls; gofer or direct file access; netstack |
| Library OS | litebox | Syscall translation through shims to a platform | Shim calls; rewritten syscalls; platform APIs |
| Language runtime | wasmtime, hyperlight-wasm, hyperlight-js, hyperlight-sandbox | Language-level memory safety plus capability-based host APIs (optionally inside a micro-VM) | Imports, WASI, host functions, marshaled values |
| Process jail | nsjail, bubblewrap | Namespaces, mounts, seccomp, capabilities, cgroups on the shared kernel | The full Linux syscall surface minus filters |
| OS-policy sandbox | sandbox-runtime | Per-OS primitives (bubblewrap, Seatbelt, Windows user and WFP) plus proxy egress | Shared kernel; local proxies |
| Policy platform | OpenShell | Supervisor with Landlock, seccomp, socket brokering and L7 policy on top of a selected backend | Shared kernel or VM, gateway RPC, network proxy |
| MCP gateway | toolhive | Containers per MCP server plus authenticated, authorized proxy | Container runtime; MCP over HTTP |
| Kubernetes orchestrator | agent-sandbox | Delegates to `runtimeClassName` and NetworkPolicy | Kubernetes API; router; in-pod daemon |
| Multi-backend service | OpenSandbox | Docker or Kubernetes backends with optional secure runtimes | REST API; proxy; in-sandbox daemon |
| SDK | E2B | None; clients of a remote control plane | HTTPS to the API and to in-sandbox daemons |

A product's guarantee is the weakest of its layers for each boundary. A
platform built on a VMM inherits VMM isolation for code execution, but its
network, credential and multi-tenant guarantees come from its own control plane.

## 2. Layering and Shared Engines

```mermaid
flowchart TD
  subgraph Engines
    FC[firecracker]
    CH[cloud-hypervisor]
    LK[libkrun]
    HL[hyperlight]
    WT[wasmtime]
    GV[gvisor]
    BW[bubblewrap]
  end
  E2BR[e2b-runtime] --> FC
  E2B[E2B SDK] --> E2BR
  MS[microsandbox] -->|msb_krun fork| LK
  KATA[kata-containers] --> FC
  KATA --> CH
  HLW[hyperlight-wasm] --> HL
  HLW --> WT
  HLJ[hyperlight-js] --> HL
  HLS[hyperlight-sandbox] --> HLW
  HLS --> HLJ
  SRT[sandbox-runtime] -->|Linux| BW
  AS[agent-sandbox] -->|runtimeClass| GV
  AS -->|runtimeClass| KATA
  OSB[OpenSandbox] -->|runtimeClass| GV
  OSB -->|runtimeClass| KATA
  OSB -->|FastSandbox| AS
```

Implications for a campaign:

- An engine defect matters to a product only if the product pins an affected
  version and reaches the code. Resolve pins from lockfiles (see the catalog).
- Products frequently add their own trusted helpers (proxies, daemons, routers)
  that are outside the engine's threat model and often less hardened.

## 3. Common Trust Boundaries

| Boundary | Where it appears | Usual deciding code | Common failure mode |
|---|---|---|---|
| Guest/workload to emulated device or kernel | VMMs, hypervisor libraries, gVisor, LiteBox | Exit handlers, virtio queues, syscall tables | Unchecked lengths and addresses, unbounded loops, state confusion |
| Guest to host filesystem | virtio-fs, gofer, bind mounts, WASI preopens, `/input` and `/output`, execd file APIs | Path walk and open helpers | `..`, symlink races, absolute paths, handle reuse |
| Workload to network | TSI, tap and nftables, NetworkPolicy, proxies, netstack, allowlists | Proxy and matching code, rule generation | Proxy bypass via alternate families, suffix-matching bugs, DNS rebinding, metadata reachability |
| Workload to host functions or tools | Hyperlight, Wasm imports, hyperlight-sandbox tools, MCP tools | Marshaling and dispatch | Missing validation, broad tools, panics on guest data |
| Tenant to control plane | OpenSandbox, e2b-runtime, agent-sandbox, toolhive, microsandbox, OpenShell gateway | Auth middleware, ownership checks | Development defaults left on, ID-only authorization, exempt routes |
| Router or proxy to sandbox | agent-sandbox router, OpenSandbox proxy, e2b client proxy | Header parsing and target selection | Client-chosen targets, SSRF to cluster or metadata, cross-tenant routing |
| Orchestrator to isolation backend | Kata annotations, gVisor flags, runtimeClass, OpenSandbox runtime selection | Admission and config parsing | Tenant-selectable downgrade, silent fallback |
| Snapshot and clone | Firecracker, Cloud Hypervisor, microsandbox, e2b-runtime, Hyperlight | Restore and resume paths | Shared entropy or credentials across clones, trusted snapshot inputs exposed to tenants |
| Secrets to workload | microsandbox, e2b-runtime, OpenSandbox vault, OpenShell, sandbox-runtime, toolhive | Injection and redaction code | Secrets in environment, logs or responses |

## 4. Host Kernel and Hypervisor Abstractions

| Target | Linux | macOS | Windows | Hardware notes |
|---|---|---|---|---|
| firecracker | KVM | - | - | x86_64, aarch64 |
| cloud-hypervisor | KVM, MSHV | - | - | x86_64, aarch64; SEV-SNP, TDX, VFIO |
| libkrun | KVM | HVF | WHP | GPU (virtio-gpu); SEV, TDX, Nitro features |
| microsandbox | via msb_krun | via msb_krun | via msb_krun | inherits libkrun |
| hyperlight family | KVM, MSHV | check README | WHP with surrogate | no guest OS |
| gvisor | systrap, KVM platforms | - | - | nvproxy for NVIDIA GPUs |
| litebox | userland and kernel platforms | - | userland platform | SEV-SNP, OP-TEE, LVBS runners |
| kata-containers | QEMU, Cloud Hypervisor, Firecracker, Dragonball | - | - | TDX, SEV-SNP for confidential containers |
| wasmtime | native | native | native | Cranelift backends per architecture |
| nsjail, bubblewrap | namespaces, seccomp | - | - | - |
| sandbox-runtime | bubblewrap and seccomp | Seatbelt | local user and WFP | - |
| OpenShell | Landlock, seccomp, supervisor | - | MXC path | see its profile |
| orchestrators | Docker, Kubernetes, Nomad | Docker Desktop for local use | Docker Desktop for local use | backend dependent |

Source review on Windows cannot validate any Linux kernel, KVM, CNI, Seatbelt or
WFP behavior. Keep those cases blocked until measured in the matching lab.

## 5. APIs and Untrusted Inputs

| Interface type | Examples | Review focus |
|---|---|---|
| VMM control API | Firecracker HTTP socket, Cloud Hypervisor HTTP and D-Bus, libkrun C API | Who can reach it; documented trust; parsing robustness |
| Guest-facing device and syscall surface | virtio, MMIO/PIO, Sentry syscalls, LiteBox shims | Bounds, loops, state machines; existing fuzzers |
| Host-function and import ABI | Hyperlight FlatBuffers, Wasm component model, JS bindings | Verification before decode; type and length checks |
| In-sandbox daemons | envd, sandboxd, execd, Kata agent, microsandbox agentd | Authentication, listener scope, path confinement |
| Control-plane REST/gRPC | e2b-runtime OpenAPI, OpenSandbox lifecycle, agent-sandbox CRDs, ToolHive API, OpenShell gateway | Auth modes, ownership, exempt routes, rate limits |
| Proxies | sandbox-runtime HTTP/SOCKS, OpenShell L7 relay, routers, egress sidecars | Target selection, matching precision, protocol coverage |
| Policy languages | Kafel, Cedar, Rego, NetworkPolicy, domain patterns | Default action, compile correctness, evaluation gaps |

## 6. Dependencies That Recur

- **rust-vmm crates** (`kvm-ioctls`, `vm-memory`, `virtio-queue`, `seccompiler`,
  `linux-loader`, `vhost`) are shared by Firecracker, Cloud Hypervisor, libkrun
  and parts of Kata. A rust-vmm advisory needs per-product version resolution.
- **Wasmtime and Cranelift** under hyperlight-wasm and hyperlight-sandbox, with
  `wasmtime-wasi-http` and `cap-std` for capabilities.
- **Kubernetes client libraries and controller-runtime** in agent-sandbox,
  ToolHive and OpenSandbox's operator.
- **JWT, OIDC and policy engines** (`go-jose`, `golang-jwt`, `go-oidc`, Cedar,
  regorus) in ToolHive, e2b-runtime and Kata.
- **Container runtimes** (Docker, containerd, Podman) as trusted infrastructure
  for OpenSandbox, ToolHive, Kata and OpenShell's container drivers.

## 7. Recurring Risk Patterns (Leads)

These patterns showed up in more than one target's source or documentation.
Each is a lead to test per target, not a finding.

1. **Permissive defaults for development**: authentication skipped when no key
   is configured, `AllowAll` router authorizers, allow-all agent policies, audit
   instead of enforce. Check startup validation and documentation.
2. **Client-chosen routing targets**: headers or IDs that pick a destination
   pod, IP or sandbox. Look for SSRF to cluster-internal services and missing
   ownership checks.
3. **Trusted inputs exposed to tenants**: snapshots, disk images with backing
   files, VMM API sockets and runtime flags are trusted by engines but may be
   tenant-controlled in products.
4. **Path confinement in host-side helpers**: file proxies and in-sandbox daemons
   reimplement path checks; symlink races and absolute paths recur.
5. **Proxy-only egress**: if the proxy is the only control, any non-proxied
   socket family, DNS path or local socket becomes a bypass.
6. **Clone and reuse state**: warm pools, snapshot resume and instance pooling
   can share entropy, credentials, memory or files across tenants.
7. **Backend downgrade**: tenants able to influence runtime class, hypervisor or
   isolation flags, or silent fallback when a secure backend is missing.
8. **Secrets in environment and logs** despite designs that intend egress-time
   or file-based injection.
9. **Unfuzzed parsers**: several products have no fuzz targets for their own
   device, protocol or daemon parsers even when their engines are heavily fuzzed.
10. **Version drift**: products embedding engines through forks or pins that lag
    upstream security fixes.

## 8. Using This Document

- During campaign setup, select class skills from section 1 and order targets
  by section 2 (engines before embedders).
- When a pattern from section 7 is confirmed in one target, add a case for every
  other selected target where the same boundary exists, with its own evidence.
- Update this document when profiles change. Record new revisions in the catalog.

## 9. Link to the Knowledge Base Pattern

The [sandbox vulnerability knowledge base](../.github/skills/sandbox-vuln-kb/reference/pattern.md)
tags every public bug by what the trusted side assumed about untrusted input.
The patterns in section 7 map onto those tags, so `kbq.py variants` can turn a
confirmed concern in one target into hypotheses for the others.

| Section 7 pattern | Violated assumption | KB interfaces to query |
|---|---|---|
| 1 Permissive defaults | completeness, identity | `egress-proxy`, `identity-endpoint`, `command-allowlist` |
| 2 Client-chosen routing targets | identity | `identity-endpoint`, `pool-lifecycle`, `shared-storage` |
| 3 Trusted inputs exposed to tenants | provenance | `snapshot-restore`, `vmm-api`, `config-file` |
| 4 Path confinement in helpers | timing | `virtio-fs`, `procfs-mount`, `vsock-guest-agent`, `writable-root` |
| 5 Proxy-only egress | completeness | `egress-proxy`, `credential-broker`, `io-uring` |
| 6 Clone and reuse state | uniqueness | `snapshot-restore`, `pool-lifecycle` |
| 7 Backend downgrade | completeness | `container-hooks`, `device-cgroup`, `config-file` |
| 8 Secrets in environment and logs | provenance, completeness | `credential-broker`, `output-channel` |
| 9 Unfuzzed parsers | shape, order | `virtio-device`, `mmio-pio-dma`, `host-function`, `mcp-protocol` |
| 10 Version drift | (any) | Resolve pins, then `kbq.py search <engine>` for fixed CVEs |

The knowledge base adds two classes this comparison did not list separately:

- **Host-executed files in local agent sandboxes** (`config-file`, provenance):
  agent configs, MCP manifests, editor settings and git hooks written inside the
  sandbox and later run by the host. Relevant to sandbox-runtime, OpenShell and
  any harness built on bubblewrap or nsjail.
- **Argument injection into pre-approved commands** (`command-allowlist`,
  completeness): flags such as `-exec` or `--pre` on commands that bypass
  approval.
