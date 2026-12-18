# The untrusted → trusted pattern (compact)

**One sentence:** a trusted component consumes structured input from a less-trusted side and trusts something about it that the attacker controls.

What it trusts (the `violated_assumption` tag):

| Tag | The trusted side assumes… | Typical bug | Typical test |
|---|---|---|---|
| `shape` | pointers, lengths, types and structure are well-formed | OOB, UAF, type confusion, deserialisation | coverage / snapshot fuzzing with sanitisers |
| `order` | messages, calls or events arrive in the expected sequence | IPC ordering bugs, state confusion, nested-virt state | message-order fuzzing, state-machine models (TLA+) |
| `timing` | what it checked is what it uses | TOCTOU, double fetch, symlink races, check-then-reconnect | race harnesses, invariant checks, model checking |
| `provenance` | it knows who wrote the input | prompt/tool-metadata injection, config-file trust, forged quotes | injection corpora, provenance audit of every file the host later reads |
| `identity` *(ext.)* | the caller owns the object it names | cross-tenant access, sandbox-ID / pool ownership | authz matrix tests across tenants and sessions |
| `completeness` *(ext.)* | its filter covers every path | allow/deny-list bypass, argument injection, io_uring around syscall hooks, broad egress wildcards | enumerate alternate entry paths, differential policy tests |
| `uniqueness` *(ext.)* | cloned or restored state is fresh | shared RNG/secrets after snapshot fork, warm-pool residue | clone twice and diff entropy, keys, tokens, files |

## Where it shows up (the `layer` tag)

| Layer | Trusted side | Untrusted → trusted interface | Breaks in the literature | Method that found them |
|---|---|---|---|---|
| agent-harness | planner LLM, policy engine | tool outputs, pages, documents, tool descriptions, rule/config files | indirect prompt injection; MCPTox tool-metadata poisoning; AIShellJack rule files | injection benchmarks (AgentDojo, MSB) |
| protocol-edge | MCP host, browser agent, egress/credential proxy | MCP manifests, HTTP, OAuth scopes, proxy host matching | AgentBound blocked 9/14 MCP attacks, the rest stayed inside granted permissions; over-privileged connectors | manifest and scope analysis |
| language-runtime | host runtime | Wasm imports, WASI/WIT, host functions, V8 handles | leaked isolated-vm `Reference`; vm2/smolagents/n8n escapes; WASMaker differential bugs | differential fuzzing |
| browser | browser process, V8 trusted space | pointer tables; Mojo messages and handles | CVE-2025-2783 (handle logic); CVE-2021-30633 (IPC ordering); V8-sandbox bypasses | IPC and message-order fuzzing |
| os-process | host kernel, container runtime, local agent host | syscalls, procfs, io_uring, mount/config translation, config files the host executes | runc 2025 trio; NVIDIA toolkit TOCTOU; Kata 2020 two-layer chain; Cursor/Codex/Copilot config-file CVEs | invariant checks, syzkaller, file-provenance audit |
| vmm | host VMM process and **host-side helpers** | virtio, MMIO/PIO/DMA, vsock guest agents, VMM API, virtio-fs, socket relays | V-Shuttle (17 CVEs), Truman (54 bugs), Morphuzz (110 crashes); Docker Sandboxes virtio-fs/relay CVEs (Sep 2026) | snapshot fuzzing; race testing of helpers |
| hypervisor | hypervisor, root partition | VMCS/VMCB state, hypercalls, VMBus | KVM "EPYC escape" CVE-2021-29657; NecoFuzz; hAFL2 (vmswitch); HyperFuzzer | whitebox boundary-state generation |
| tee (one category; `tee_form` + `tee_impl` facets) | the TEE's trusted software: enclave runtime/SDK (SGX, Keystone, VBS enclave), secure-world OS and trusted apps (TrustZone TEE OS, VTL1 Secure Kernel/trustlets), CVM guest kernel and firmware/paravisor (TDX module, AMD-SP, CCA RMM), coprocessor/accelerator firmware; plus the verifier/relying party | every host→TEE gate (ECALL/OCALL returns, SMC + GP TEE Client API params, securecalls with host pointers, TDCALL/GHCI, GHCB/#VC, #VE, RSI/RMI); injected interrupts/exceptions; paging and page-move APIs; shared memory and bounce buffers; attestation quotes, collateral and measurement logs; the physical bus where the implementation's security model includes it | enclave: Tale of Two Worlds, AsyncShock, "Playing It SFAPE"; secure world: Boomerang, Trust Issues, GlobalConfusion, Breaking VSM (VTL0→VTL1); CVM: WeSee, Heckler, CacheWarp, Heracles, RMPocalypse, StackWarp; cross-form physical/attestation: BadRAM, Battering RAM, TEE.fail | per-gate interface enumeration + fuzzing (TEEzz, PartEmu, kAFL for TDX guests, Hyperseed); MSR sweeps; verifier testing; score TM from the implementation's own security model (rule R5) |
| control-plane | sandbox service | sandbox/session ids, pool check-in/out, routing, metering | shared stores across GPTs; cross-tenant AI-as-a-service (Wiz) | authz matrices, lifecycle fuzzing |

## What the pattern predicts (use these to rank hunts)

1. **Reverse interfaces are under-tested.** Bugs cluster where the trusted side consumes *events* (exceptions, interrupt injection, OCALL returns, tool outputs, IPC replies). Method that transfers: list every host-input site statically, fuzz each, measure coverage against the list (Intel TDX guest hardening) — apply to VMBus, Mojo, MXC brokers, MCP clients.
2. **Brokers and runtimes fail on logic; device models fail on memory.** runc, Kata, GKE Autopilot, CVE-2025-2783 and FORCEDENTRY were races, symlinks, policy gaps or handle confusion — sanitiser fuzzing misses them; invariants, message-order testing and model checking find them.
3. **Stacked layers do not multiply security when one layer translates config for the next** (Kata 2020: unenforced device cgroup + rootfs symlink crossed both container and VM).
4. **AI adds a probabilistic component to the TCB.** LLM-written policies (Conseca, DRIFT, ceLLMate, AirGapAgent, RTBAS) are targets in their own right.
5. **Alternate entry paths are separate interfaces:** io_uring vs syscall hooks; snapshot clones share RNG and secrets; old kernels drop Landlock rights silently.

## Sandbox classes at a glance

| Class | Boundary | Interface width | Typical failure | AI adoption (Nov 2026) |
|---|---|---|---|---|
| Agent-harness policy / IFC (CaMeL, FIDES, Progent, Conseca) | inside agent process | planner context + tool calls | untrusted text reaches planner; LLM-written policy | research, early middleware |
| Protocol-edge mediation (AgentBound, ceLLMate, MCP gateways, credential proxies) | proxy / extension | MCP, HTTP, OAuth | over-broad allow-lists, open DNS, proxy CA and host matching | standard in hosted sandboxes |
| Language / Wasm SFI (Wasmtime, V8 isolates, RLBox, LFI) | in-process | imports, host functions | leaked handles, interpreter escapes, Spectre | wrapped in VMs in production |
| OS process containment (Seatbelt, bubblewrap, Landlock, AppContainer/MXC) | shared kernel | whole syscall table minus filters | config-file trust, writable-root resolution, argument injection, io_uring | default for local coding agents |
| User-space kernel (gVisor) | Sentry | reduced syscalls, gofer RPC, GPU ioctls | Sentry bugs, GPU proxying | Modal, GKE, GPU paths |
| Containers (runc) | shared kernel | full syscalls, procfs, mounts | runc/toolkit TOCTOU, exposed sockets | open-source RL / MCP tooling |
| microVM / VMM (Firecracker, Cloud Hypervisor, OpenVMM/NVX) | hardware VM | virtio, vsock agents, host helpers | device-model memory bugs; **host-helper logic**; snapshot uniqueness | dominant for hosted agents |
| Kernel-less micro-VM (Hyperlight) | hardware VM, no guest kernel | host function calls | host-function argument validation | Front Door edge actions, CodeAct |
| Unikernel / LibOS (Unikraft, Gramine, LiteBox) | VM or enclave | narrow ABI | Iago-style return-value trust | niche |
| Confidential VM / GPU TEE (TDX, SEV-SNP, CCA, H100 CC) | protects guest from host | #VC/#VE, interrupts, page APIs, DRAM, attestation | injection, page-move oracles, interposers, forged attestation | confidential inference |

## Open research gaps (good targets)

1. No system combines harness IFC labels with a hardware boundary (a label-aware egress proxy at a hosted micro-VM sandbox host would be new).
2. Containment benchmarks stop at containers — no microVM, gVisor, Hyperlight or MXC escape suite (SandboxEscapeBench-style nested flags would double as a regression set).
3. MicroVM host-side helpers are the new weak point (virtio-fs, relays, egress proxies with TLS interception, secret resolution).
4. Reverse-interface coverage is unmeasured outside TDX (VMBus, Mojo, MXC brokers, MCP clients).
5. Snapshot uniqueness is rarely tested although fork/clone is a headline feature.
6. Attestation verifiers are thin and under-fuzzed after TEE.fail and DDRop.
7. Browser-agent enforcement lacks a browser-native hook (ceLLMate relies on a deprecated extension API) — relevant to Edge.
