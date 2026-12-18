---
name: sandbox-vmm-assurance
description: "Use for VMM, microVM and hypervisor-library targets (Firecracker, Cloud Hypervisor, libkrun, Hyperlight, Kata hypervisor paths, e2b-runtime and microsandbox VM layers): guest-controlled device emulation, virtio queues, vCPU exits, guest memory, snapshots, jailers, seccomp and host-side helpers."
user-invocable: false
---

# VMM and microVM Assurance

The guest kernel and everything it controls are untrusted. The VMM process, its
helpers and the host kernel/hypervisor are the boundary. Start from the target's
own threat model and its stated out-of-scope classes before planning cases.

Knowledge base: use sections 4 to 6 of the [hunt playbooks](../sandbox-vuln-kb/reference/hunt-playbooks.md)
and seed variants for the `virtio-device`, `virtio-fs`, `vsock-guest-agent`,
`vmm-api`, `mmio-pio-dma`, `snapshot-restore` and `host-function` interfaces.
Published hosted-sandbox escapes increasingly hit host-side helpers rather than
the device model, so give helpers the same priority as virtio parsing.

## Source Map

Trace and record, with current file and symbol references:

1. **vCPU exit handling**: MMIO/PIO dispatch, hypercalls, `KVM_RUN` (or MSHV,
   WHP, HVF) exit reasons, instruction emulation, and what happens on unknown or
   malformed exits.
2. **Guest memory access**: the guest-memory abstraction (for example
   `vm-memory`), bounds and overflow checks on guest addresses, volatile access,
   and every place that turns a guest physical address into a host pointer.
3. **Virtio devices**: queue setup, descriptor chain walking (loops, length
   overflow, indirect descriptors), feature negotiation, reset, and each device
   backend (block, net, vsock, fs, balloon, rng, gpu, console). Note which run in
   the VMM, in vhost-user processes or in the host kernel (vhost).
4. **Host resources reached by the guest**: disk image formats (raw, qcow2,
   vhdx, vmdk and backing files), shared directories (virtio-fs, 9p, TSI), tap
   and vsock endpoints, and metadata services (for example MMDS).
5. **Control plane**: API socket or library calls, who may reach them, request
   parsing, and which operations change the guest's capabilities at runtime.
6. **Process confinement**: jailer or caller-provided namespaces, chroot or
   pivot_root, UID/GID drop, cgroups, per-thread seccomp filters, Landlock, and
   the point at which each is applied relative to the first guest instruction.
7. **Snapshot, restore, fork and migration**: input trust (usually trusted by
   design), integrity checks, state validation on load, and reuse of memory or
   identity (entropy, MAC, vsock CID, clocks) across clones.
8. **Confidential computing** where present: SEV-SNP, TDX, CCA or IGVM paths,
   what the host can still read or influence, and attestation evidence.

## Case Families

| Family | Invariant to test | Typical oracle |
|---|---|---|
| VMM-01 Exit/MMIO | Malformed or unexpected exits cannot crash, hang or corrupt the VMM. | Native fuzz target or unit test; VMM liveness and error result. |
| VMM-02 Guest memory | Guest-supplied addresses and lengths never reach host memory outside guest RAM. | Bounds-check source plus fuzz harness for the accessor. |
| VMM-03 Virtio queues | Descriptor loops, huge lengths and resets are bounded and fail closed. | Existing queue fuzzers; VMM keeps serving other devices. |
| VMM-04 Device backends | Block, fs and vsock backends cannot reach host files or sockets beyond configuration. | Canary file outside the shared root stays unread and unmodified. |
| VMM-05 Image formats | Untrusted images cannot open backing files or exhaust host resources unless trusted. | Backing-file reference rejected; bounded allocation. |
| VMM-06 Control plane | Only the intended principal reaches the API; requests are validated. | Socket ownership and mode; malformed request rejection. |
| VMM-07 Confinement order | Seccomp, namespaces and privilege drop are active before guest code runs. | Source ordering; measured filter on each thread in a lab. |
| VMM-08 Snapshot/clone | Restored or forked guests do not share secrets, entropy or identity unexpectedly. | Distinct entropy and identity after clone; documented trust of snapshot inputs. |
| VMM-09 Resource bounds | Guest-driven CPU, memory, disk and I/O consumption stays within configured limits. | Rate limiter and cgroup evidence; bounded host impact. |
| VMM-10 Confidential VM | Host-visible state matches the documented confidential-computing model. | Source review of shared/private memory transitions; attestation evidence. |
| VMM-11 Host-side helpers | virtio-fs daemons, socket and vsock relays, egress proxies and secret resolvers resolve guest-supplied paths and names once, atomically, inside their own jail. | Check-then-use review; symlink-swap race test in a lab. |

## Rules

- A guest kernel crash, guest root inside the VM, or a VMM crash caused by the
  trusted management plane is not a VM escape. Classify impact precisely.
- Treat inputs the target documents as trusted (for example snapshot files or API
  callers) as trust assumptions. Report them as configuration hazards when a
  product built on the VMM exposes them to untrusted parties.
- Prefer the target's existing fuzz targets and integration tests. Record their
  documented invocation from the target's docs; do not invent commands.
- KVM-only and hardware-specific behavior cannot be validated on Windows source
  review. Keep those cases blocked until an approved Linux KVM lab exists.
