# Hunt playbooks by layer

Each playbook: **enumerate** (what to list), **invariants** (what must hold), **methods**, **KB tools** (record ids — `kbq.py show <id>`), **seed bugs** (ids to vary). Always start with `kbq.py surface <product>` and `kbq.py variants <seed>`.

Rules for every hunt: test only on sandboxes, subscriptions and builds you own or are authorised to test; never against production tenants or other customers; record hypotheses and evidence as `HUNT-*.yaml` in your private overlay (embargoed, never in a public repo); report confirmed issues through the vendor's coordinated disclosure programme.

---

## 1. Agent harness and protocol edge (`agent-harness`, `protocol-edge`)
- **Enumerate:** every channel that reaches the planner's context (tool outputs, retrieved docs, web pages, issues/READMEs, tool descriptions, MCP manifests); every action the agent can take without approval; every secret the proxy can inject and the hosts it will inject for.
- **Invariants:** untrusted data never changes *which* tool is called or its privileged arguments; tool metadata is pinned; a granted OAuth/MCP scope is the smallest needed; secrets are injected only for exact host matches; DNS and raw sockets are blocked when HTTP egress is filtered.
- **Methods:** injection corpora (AgentDojo, MCP Security Bench), manifest/scope diffing, proxy host-matching fuzz (wildcards, IDN, ports, CONNECT, redirects), DNS exfil probes.
- **KB tools/benchmarks:** `agentdojo-2024`, `mcp-security-bench-2025`, `agent-security-bench-2024`, `sandboxeval-2025`.
- **Seed bugs:** `INC-2025-mcp-clients-github-mcp-server-tool-poisoning` (tool poisoning / toxic agent flow), `CVE-2025-6514` (mcp-remote), `INC-2025-codex-cloud-azure-com-in-default-dependency` (broad egress allow-list), `INC-2025-chatgpt-deep-research-shadowleak`.

## 2. Local agent sandboxes (`os-process`: config files, writable root, allow-lists)
- **Enumerate:** files inside the writable workspace that the *host* later reads or executes (`mcp.json`, `.vscode/*`, `.git/hooks`, `settings.json`, `.env`, task runners, workspace-trust state); how the writable root is resolved (cwd chosen by the model, symlinks, case folding); every pre-approved command and its argument grammar; privileged local services reachable from inside (Docker Engine API, model runners, local agent endpoints, metadata credentials).
- **Invariants:** nothing the sandboxed agent can write is later executed by the unsandboxed host; the writable root is fixed before the agent runs and is symlink/case-safe; approved commands cannot take attacker-controlled flags that execute (`-exec`, `--pre`, `-x`); privileged sockets are not reachable.
- **Methods:** file-provenance audit (list every path the host reads after a session); argument-injection grammar fuzzing; symlink/case-folding races on root resolution; socket/port scans from inside.
- **Example targets:** `ms-github-copilot-cli-local-sandbox`, `openai-codex-cli`, `gemini-cli`, `cursor`, `mxc-backend-processcontainer`, `mxc-backend-bubblewrap`, `mxc-backend-seatbelt`, `mxc-backend-isolationsession`.
- **Seed bugs:** `CVE-2025-54135`, `CVE-2025-54136`, `CVE-2025-53773`, `CVE-2025-61260`, `CVE-2026-26268` (config-file trust); `CVE-2025-59532`, `CVE-2026-50548` (writable root); `CVE-2026-22708`, `INC-2025-three-agent-products-go-test-exec-rg-pre-fd-x` (allow-list/argument injection); `CVE-2025-9074`, `CVE-2026-73218` (privileged local service).

## 3. Containers and same-kernel isolation (`os-process`)
- **Enumerate:** mounts and procfs paths the runtime touches on behalf of the container; OCI/CDI hooks and their environment; io_uring and other syscall-hook bypasses; device cgroup and seccomp/Landlock policy translation; GPU ioctls.
- **Invariants:** the runtime never follows container-controlled symlinks on the host; hooks run with a sanitised environment; every syscall entry path is filtered; policy is enforced at the layer that claims it.
- **Methods:** race harnesses on mount/procfs operations; syzkaller (+KernelGPT specs); policy differential tests across kernel versions (Landlock ABI drops).
- **KB tools:** `syzkaller-healer-kernelgpt-nd`, `knighter-2025`; benchmark `sandboxescapebench-2026`.
- **Seed bugs:** `CVE-2024-21626`, `CVE-2025-31133`, `CVE-2025-52565`, `CVE-2025-52881` (runc), `CVE-2024-0132`, `CVE-2025-23266` (NVIDIA toolkit), `CVE-2020-2023` (Kata two-layer chain).

## 4. MicroVM / VMM and host-side helpers (`vmm`) — the dominant hosted-agent boundary
- **Enumerate:** every virtio device and queue; MMIO/PIO/DMA handlers; the VMM API socket; the guest agent's API over vsock (kata-agent ttrpc, instance agents); **host-side helpers** (virtiofsd, socket/vsock relays, egress proxy, MITM CA, secret resolution, IMDS redirect); snapshot/restore/clone paths.
- **Invariants:** helpers resolve guest-supplied paths and names atomically (no check-then-use); the jail (seccomp/Landlock/userns) holds for every helper, not just the VMM; restored/cloned VMs reseed RNG and rotate secrets; descriptor chains and lengths are validated once and copied.
- **Methods:** snapshot fuzzing of devices; race testing of helper path resolution (symlink swap during open/reconnect); clone-twice-and-diff for uniqueness; proxy fuzzing (see §1).
- **Example targets:** `e2b`, `firecracker-microvm-firecracker`, `cloud-hypervisor-cloud-hypervisor`, `microsoft-openvmm`, `microsoft-nvx`, `kata-containers-kata-containers`, `ms-aks-pod-sandboxing`.
  Platform-specific targets for internal builds live in the private overlay (`reference/hunt-targets-internal.md`).
- **KB tools:** `hyperpill-2024`, `nyx-hyper-cube-2020`, `truman-2025`, `morphuzz-2022`, `v-shuttle-2021`, `cloud-hypervisor-openvmm-in-tree-fuzzing-nd`, `kafl-intel-cc-guest-hardening-nd`.
- **Seed bugs:** `CVE-2026-77179` (virtio-fs symlink TOCTOU), `CVE-2026-79994` (socket relay check-then-reconnect), `CVE-2026-1386` (Firecracker jailer symlink — unconfirmed).

## 5. Kernel-less micro-VM (`vmm` / `language-runtime`: Hyperlight, Wasm)
- **Enumerate:** every host function exposed to the guest, its argument types, the shared-memory buffers and who owns offsets/lengths; snapshot/restore of the guest; Wasm imports/WIT bindings.
- **Invariants:** host functions copy then validate (no double fetch from shared memory); lengths and offsets are bounded by the buffer the host allocated; restore resets all guest-visible state.
- **Methods:** host-function ABI fuzzing with guest-controlled pointers; differential execution across runtimes.
- **Targets:** `hyperlight-dev-hyperlight`, `hyperlight-dev-hyperlight-wasm`, `ms-agent-framework-codeact`, `ms-azure-front-door-edge-actions`, `wasmtime`, `microsoft-wassette`.
- **KB tools:** `wasmaker-2024`. **Seed bugs:** `CVE-2026-22709` (vm2), `CVE-2025-9959` (smolagents), n8n escapes (`CVE-2025-68613` …) — language sandboxes are not boundaries.

## 6. Hypervisor and nested virtualisation (`hypervisor`)
- **Enumerate:** VM-exit handlers, hypercalls, VMBus channels and synthetic devices, nested VMCS/VMCB emulation, MSR intercepts.
- **Invariants:** nested state is fully validated on every entry; L2 cannot influence L0 MMU context after INIT/SIPI; VMBus messages are bounded and ordered.
- **Methods:** boundary-state generation (NecoFuzz), snapshot fuzzing from VMCS (HyperPill), VMBus fuzzing (hAFL2), manual review of nested-virt logic.
- **Targets:** `windows-hyper-v`, `linux-kvm`, `rust-vmm-mshv`.
- **KB tools:** `necofuzz-2026`, `hyperpill-2024`, `hafl2-2021`, `hyperfuzzer-2021`. **Seed bugs:** `CVE-2021-29657`, `CVE-2026-99312` (unconfirmed).

## 7. TEEs — one category, all forms (`tee`; facets `tee_form`, `tee_impl`)
Enclaves, secure worlds, confidential VMs/realms and coprocessor/accelerator TEEs are one category with different
security models. Start every TEE hunt with the same facet questions, then use the form notes below.
- **Facets first (from `compartment/taxonomy/compartment_model.yaml` → `tee.implementations`):** isolation root
  (CPU, CPU module, security processor, firmware monitor, hypervisor); untrusted set; memory protection
  (encryption, integrity, anti-replay; physical attacks may be out of model); attestation; **reach** (what the TEE's
  trusted side can touch: host-process, normal-world, shared-only, mailbox-only).
- **Enumerate (host → TEE):** every gate and its parameters, every return/reply the TEE consumes (OCALL results,
  RPC replies, hypercall results), every injected event (interrupts, exceptions, page faults), every shared buffer,
  and every lifecycle step (load, attest, seal, migrate, tear down).
- **Enumerate (TEE → host):** what the TEE can read or write in its host because of its reach — normal-world memory
  for a secure world (Boomerang-type confused deputy, fan-out F3), the host process for an enclave, shared pages only
  for a CVM.
- **Invariants:** copy-in/copy-out then re-validate; no double fetch on host memory; host pointers are checked against
  the host range, never the TEE range; injected events cannot redirect control flow; verifiers reject stale TCB,
  debug policies and evidence not bound to the expected key and nonce.
- **Severity:** score threat-model membership from the implementation's own published model (rule R5): e.g. physical
  replay is outside Intel's stated protections for TDX and scalable SGX; host DoS is out of scope for Linux CoCo
  guests; pKVM does not promise guest availability.

### 7a. Enclave form (SGX, Keystone, VBS enclaves)
- **Enumerate:** ECALL/OCALL (EDL) or enclave exports; host pointers and lengths each accepts; enclave loading policy
  (which signed enclaves still load); for VBS enclaves, whether `EnclaveRestrictContainingProcessAccess` is used.
- **Methods:** COIN-style tests (Concurrent, Order, Input, Nested); shielding-runtime ABI checks (Tale of Two Worlds);
  single-stepping for side channels (SGX-Step); securecall fuzzing; inventory of loadable signed enclaves vs known-bad
  versions.
- **Edge-specific:** the SFAPE write-up notes a vulnerable Edge enclave (CVE-2023-36880) still loads — check Edge's
  enclave inventory and blocklisting.
- **KB tools:** `coin-attacks-2020`, `teerex-sgxfuzz-2020`. **Seed bugs:** `CVE-2026-83498`, `CVE-2023-36880`.

### 7b. Secure-world form (TrustZone TEE OS and trusted apps, VTL1 Secure Kernel and trustlets)
- **Enumerate:** SMC handlers and the GP TEE Client API parameter types per TA command; RPC back to the normal-world
  supplicant; shared-memory registration; for VTL1, securecalls from VTL0 into the Secure Kernel.
- **Invariants:** typed parameters match their declared types (GlobalConfusion); normal-world pointers are validated
  against normal-world ranges (Boomerang); TA rollback is prevented.
- **Methods:** TA fuzzing (TEEzz on devices, PartEmu by re-hosting), TEE OS fuzzing (SyzTrust), securecall fuzzing.
- **Seed works:** `breaking-vsm-by-attacking-securekernel-2020`, Boomerang, GlobalConfusion.

### 7c. Confidential-VM / realm form (TDX, SEV-SNP, CCA, pKVM protected VMs, Nitro Enclaves)
- **Enumerate (host → guest):** #VC/#VE handlers, interrupt injection points, page-state/page-move APIs, RMP
  initialisation, core-shared MSRs, MMIO/PCI and virtio inputs, paravisor (OpenHCL/SVSM) interfaces.
- **Methods:** Intel host-input enumeration + kAFL; single-stepping frameworks (SEV-Step); paravisor and RMM fuzzing.
- **Targets:** `microsoft-openvmm` (OpenHCL), `intel-tdx`, `amd-sev-snp`,
  `microsoft-confidential-sidecar-containers`.
- **KB tools:** `kafl-intel-cc-guest-hardening-nd`, `sev-step-2023`, `svsm-and-tf-rmm-fuzzers-nd`, `verismo-2024-2`.
  **Seed bugs:** `CVE-2024-25742`, `CVE-2024-25743`, `CVE-2023-20592`, `CVE-2025-0033`, `CVE-2026-40670`.

### 7d. Coprocessor and accelerator forms (secure enclave processors, GPU confidential computing)
- **Enumerate:** mailbox or command-queue messages; DMA and bounce buffers; firmware update and rollback paths.
- **Invariants:** every mailbox message is validated in the coprocessor; bounce buffers are encrypted and integrity
  protected; firmware cannot be rolled back.

### 7e. Cross-form: physical attacks and attestation
- **Enumerate:** DRAM-bus and interposer exposure (only where the implementation claims physical protection), quote
  and collateral formats, measurement logs, verifier policy.
- **Methods:** verifier fuzzing with mutated quotes/collateral; policy review (debug bits, TCB level, freshness).
- **KB tools:** `attestation-verifiers-nd`. **Seed works:** `tee-fail-2025`, `ddrop-2026`, `badram-2025`.

## 8. Browser sandbox (`browser`) — Edge
- **Enumerate:** Mojo interfaces reachable from renderer/utility processes, handle-passing paths, V8 sandbox trusted/external pointer tables, browser-agent extension hooks.
- **Invariants:** brokers validate handle type and ownership; message order cannot put the browser process in an unexpected state; no raw pointers cross the V8 sandbox.
- **Methods:** IPC/message-order fuzzing; handle-type confusion tests; reverse-interface enumeration of Mojo replies.
- **Targets:** `chromium-sandbox`. **Seed bugs:** `CVE-2025-2783`, `CVE-2021-30633`; work `v8-sandbox-bypass-research-2024`.

## 9. Control planes and pools (`control-plane`)
- **Enumerate:** sandbox/session id issuance and checks, pool check-in/check-out and reset steps, file stores shared within a project, routing across regions.
- **Invariants:** every API checks that the caller owns the sandbox id; a recycled sandbox has no residue (files, env, tokens, processes); per-user isolation inside a shared project is explicit.
- **Methods:** authz matrix across two tenants/users; recycle-and-inspect; id guessing/enumeration.
- **Targets:** `ms-m365-copilot-copilot-studio-code-interpreter`, `ms-aca-dynamic-sessions`, `ms-foundry-code-interpreter`, `ms-windows-365-for-agents`.
- **Seed bugs:** `INC-2024-chatgpt-custom-gpts-code-interpreter-shared`, `INC-2024-hugging-face-inference-replicate-wiz-ai-as-a`, `INC-2024-sap-ai-core-sapwned`.
