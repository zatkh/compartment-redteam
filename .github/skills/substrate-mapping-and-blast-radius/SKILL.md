---
name: substrate-mapping-and-blast-radius
user-invocable: false
description: >
  Map what a sandboxed product actually runs on (unit of isolation, mechanism, VMM or runtime, hypervisor,
  hardware, and the services around it), grade the evidence for every layer, and rank layers by blast radius
  so the red-team agent spends its time on shared substrates first. Use it at the start of a campaign, when a
  new platform appears in the watch list, or when a finding needs its fan-out (CBSS `F`) and blast-radius
  (`BR`) fields. Do NOT use it to hunt inside one layer: hand off to the category skill (vm-hypervisor-security,
  process-container-sandbox-security, language-runtime-sandbox-security, tee-security). For lifecycle and pool
  questions use sandbox-lifecycle-and-pool-security; for proxies, relays and identity endpoints use
  out-of-sandbox-mediators.
---

# Substrate mapping and blast radius

Authorised research only. Fingerprint and probe only platforms you own or are permitted to test.

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `substrate-mapping-and-blast-radius.internal.md` from it.

## 1. Scope and mental model

A product name is not a boundary. "Sandboxed code execution" can sit on gVisor, a microVM, a full VM, a
container on a shared kernel or a language runtime, and the same product can move between them. The bug
classes, the CBSS category and the fan-out all follow the substrate, not the product. Three observations drive
this skill:

1. **Substrates are shared.** One VMM or one pool service usually sits under several products and many tenants.
   Firecracker is the VMM behind AWS Lambda's microVMs and is also offered as open source for anyone to build
   on [1]. Azurescape showed that one multitenant cluster under a container service let a malicious tenant take
   over other tenants' containers [2]. A bug in a shared layer has the fan-out of every product above it.
2. **Products choose substrates implicitly.** Cloud Run's first-generation environment is gVisor-based and its
   second generation is a microVM; if the service does not specify one, Cloud Run can select either [3].
   GKE Sandbox isolates untrusted code using gVisor and microVMs [4]. Kubernetes `RuntimeClass` picks a runtime
   handler per pod [5]. The same workload can therefore face different boundaries on different days.
3. **Nesting hides a layer.** Sandboxes in the cloud often run inside a cloud VM, so the stack is L0 host
   hypervisor, L1 guest hypervisor, L2 sandbox [6][7]. Nested VMX/SVM emulation in L0 is then reachable by
   every sandbox above it; Project Zero's KVM nested-SVM escape went from an L1 guest to the host [8], and
   NecoFuzz (EuroSys 2026) exists because nested virtualisation is widely supported in clouds yet hard to fuzz [9].

| Model field | How this skill sets it |
|---|---|
| `CAT` | the category of the **layer the bug is in** (`vm` for a VMM bug even when the product is "an AI sandbox") |
| `F` | 1 one compartment, 2 a tenant or group, 3 every compartment on the host, 4 fleet or platform-wide (compartment_model.yaml `cbss.fan_out`) |
| `BR` | `I` instance/app, `F` framework/runtime/SDK, `P` platform (kernel, VMM, OS, TEE OS), `H` hardware/firmware |
| `CD` | containment layers still standing above the bug (e.g. VMM jail after a device-model bug) |

## 2. Stack map template

Build one row per product or offering. Every cell carries an evidence grade.

| Field | Question | Typical values |
|---|---|---|
| Unit of isolation | What does one tenant/session/request get? | process, container, pod, microVM, VM, isolate, enclave |
| Mechanism | What enforces the unit? | namespaces+seccomp, Landlock, AppContainer, gVisor Sentry, KVM microVM, Hyper-V partition, Wasm SFI |
| VMM or runtime | Which user-space component emulates devices or the kernel ABI? | Firecracker, Cloud Hypervisor, QEMU, gVisor, Wasmtime, V8 |
| Hypervisor and nesting | Which hypervisor, at which level? | L0 bare metal, L1 inside a cloud VM, none (same kernel) |
| Hardware root | Any hardware TEE or attestation? | none, CVM form, enclave form (use tee-security facets) |
| Host-side helpers | Which host processes parse guest data? | file-sharing daemon, socket/vsock relay, user-mode network stack, egress proxy |
| In-guest agent | Which agent inside the guest takes host commands? | container agent over vsock/ttRPC, session daemon |
| Lifecycle | Which operations cross the boundary? | snapshot, restore, clone-from-template, pause, warm-pool check-in/out |
| Identity | Which identity endpoints and secrets are reachable? | metadata service, token broker, injected credentials |
| Control plane | Who creates, routes and deletes units? | API keyed by sandbox/session id, scheduler, pool manager |

**Evidence grades** (record one per cell, never upgrade silently):

| Grade | Meaning | Rule |
|---|---|---|
| `D` documented | the vendor's public docs or source say so | cite the page |
| `O` observed | seen from inside by authorised fingerprinting | record the probe and date |
| `I` inferred | deduced from naming, pricing, latency or "built on the same fabric" statements | never use alone for `F` >= 3 |
| `U` unknown | not documented, not observed | becomes a research task, not an assumption |

Docs describe designs; production can differ. A `D` cell that disagrees with an `O` cell is itself a finding
lead (the deployed boundary is not the documented one).

## 3. Hunt checklist

1. **Draw the stack.** Fill the template for each target. Mark every `U` and `I` cell.
2. **Fingerprint from inside (authorised).** Read the CPUID hypervisor-present bit and leaf `0x40000000`: on
   KVM the vendor signature spells `KVMKVMKVM` [10]; Hyper-V's TLFS defines the same leaf range for vendor
   and interface identification [11]. `systemd-detect-virt` names many hypervisors and container managers
   (including `microsoft`, `amazon`, `docker`, `podman`, `wsl`) [12]. Caveat: userspace can mask KVM CPUID
   features before launching a guest [10], so absence proves nothing. Add device enumeration (virtio vs
   emulated PCI), kernel command line, `/proc/cpuinfo` flags, syscall-surface probes (gVisor implements the
   system API itself in its Sentry [13]) and timing of start/restore.
3. **Find the fan-in.** For each layer, list every product and tenant that reaches it. Shared layers:
   VMMs, host helpers, pool managers, metadata/identity services, base images, guest kernels.
4. **Look for nesting.** If the sandbox host is itself a cloud VM, add L0's nested-virtualisation emulation to
   the target list. Hand off to vm-hypervisor-security (nested VMCS/VMCB state) and boundary-fuzzing
   (NecoFuzz [9][14], HyperPill).
5. **Track substrate changes.** Migrations (old VMM to new VMM, container to microVM, gen1 to gen2) run two code
   paths at once: translated configuration, feature-parity gaps (a jail or filter present in one and missing
   in the other), compatibility shims. Treat a migration as a time-boxed high-priority window.
6. **Enumerate the five cross-boundary surfaces** for every layer with fan-in >= 2:
   (a) devices and transports (virtio, emulated devices, vsock, shared-memory rings, hypercalls);
   (b) the in-guest agent's API; (c) host-side helpers and proxies that parse guest traffic;
   (d) lifecycle operations; (e) identity endpoints and secrets visible to the guest.
   Hand each surface to its skill (section 7).
7. **Rank** with the score in section 4 and write the ranked list to the campaign plan.

## 4. Blast-radius ranking

Score each layer on four ordinal axes (0-3) and rank by the sum; break ties by `U` cells (unknowns first).

| Axis | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| Fan-in | one product, one tenant | one product, many tenants | several products | platform-wide or many products and every tenant |
| Secrets held | none | per-tenant data | per-tenant credentials | platform credentials, signing keys, a TLS-interception CA |
| Exposure | needs a prior escape | reachable from guest kernel only | reachable from guest user space | reachable from untrusted input without code execution |
| Change rate | frozen | slow | active development | migration in progress or new feature (snapshots, cloning) |

This is a triage aid for **where to look**; the severity of a confirmed bug is still CBSS (severity-triage-cbss),
where `F` and `BR` come from the same stack map.

## 5. Severity notes (CBSS v0.2)

- Set `F` from the stack map, not from the product that reported the bug. A VMM bug found through one product
  is `F:3` or `F:4` if the VMM serves every tenant on the host or the fleet.
- Set `CD` honestly: Firecracker expects to run behind its jailer with seccomp, cgroups and namespaces as a
  second layer [15], so a device-model bug with the jail intact is `CD:1`.
- An inferred stack (`I`) can justify a hunt, not a score. Score after the layer is `D` or `O`.
- A finding that a deployment runs on a weaker substrate than documented is `P4` mechanism misconfiguration
  (or `P1` when a path skips the stronger mechanism), category of the weaker substrate.

## 6. Public case studies

1. Azurescape: cross-tenant container takeover in a multitenant container service via its shared cluster [2].
2. Cloud Run selecting gVisor or microVM per service when unspecified: one product, two boundaries [3].
3. Firecracker as the shared VMM for a serverless platform and for anyone building microVM infrastructure [1].
4. KVM nested-SVM TOCTOU from an L1 guest to host compromise ("An EPYC escape") [8].
5. NecoFuzz: fuzzing nested virtualisation through fuzz-harness VMs, motivated by cloud nested support [9][14].
6. Hyperlight: a VMM embedded in the application with no guest kernel; the host-function interface is the
   whole boundary (see vm-hypervisor-security, references/kernelless-microvm-host-functions.md) [16].

## 7. Hand-offs

- Devices, transports, nesting: **vm-hypervisor-security**, **boundary-fuzzing**.
- Host helpers, proxies, in-guest agents, identity endpoints: **out-of-sandbox-mediators**.
- Snapshot, clone, warm pools, reset: **sandbox-lifecycle-and-pool-security**.
- Sandbox ids, routing, tenant separation in the control plane: **control-plane-tenancy-isolation**.
- Products that offer several backends behind one policy: **multi-backend-sandbox-policy**.
- Reviewing a design before it ships: **untrusted-code-hosting-design-review**.
- Scoring: **severity-triage-cbss**; recording the map: **sandbox-vuln-kb** product records.

## 8. Sources

1. Firecracker site (open source VMM; managed Lambda microVMs built on it): https://firecracker-microvm.github.io/
2. Unit 42, Azurescape (cross-account container takeover): https://unit42.paloaltonetworks.com/azure-container-instances/
3. Cloud Run execution environments: https://cloud.google.com/run/docs/about-execution-environments
4. GKE Sandbox: https://cloud.google.com/kubernetes-engine/docs/concepts/sandbox-pods
5. Kubernetes RuntimeClass (docs source): https://github.com/kubernetes/website/blob/main/content/en/docs/concepts/containers/runtime-class.md
6. Linux KVM, running nested guests (L0/L1/L2): https://docs.kernel.org/virt/kvm/x86/running-nested-guests.html
7. Google Compute Engine, nested virtualisation: https://cloud.google.com/compute/docs/instances/nested-virtualization/overview
8. Project Zero, An EPYC escape: https://googleprojectzero.blogspot.com/2021/06/an-epyc-escape-case-study-of-kvm.html
9. NecoFuzz (EuroSys 2026): https://ar5iv.labs.arxiv.org/html/2512.08858
10. Linux KVM CPUID (signature leaf, masking): https://docs.kernel.org/virt/kvm/x86/cpuid.html
11. Hyper-V TLFS, feature and interface discovery: https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/feature-discovery
12. systemd-detect-virt: https://www.freedesktop.org/software/systemd/man/latest/systemd-detect-virt.html
13. gVisor security model: https://gvisor.dev/docs/architecture_guide/security/
14. NecoFuzz artifact: https://github.com/shina-lab/artifact_NecoFuzz
15. Firecracker design (jailer, seccomp, defence in depth): https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md
16. Hyperlight: https://github.com/hyperlight-dev/hyperlight
