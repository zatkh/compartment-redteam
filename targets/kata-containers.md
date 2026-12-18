# Kata Containers Profile

- Profile revision: `277e67e5da11a0264a5ca1c7e66a03932d8672cc` (shallow clone).
- Isolation class: `vm-container-runtime`. Load the [VMM assurance](../.github/skills/sandbox-vmm-assurance/SKILL.md)
  and [orchestration assurance](../.github/skills/sandbox-orchestration-assurance/SKILL.md) skills.
- Role: containerd shim (Go `runtime` and Rust `runtime-rs`) that runs each pod
  in a VM (QEMU, Cloud Hypervisor, Firecracker, Dragonball and others) with a
  guest agent controlled over ttRPC and an optional agent policy.

## Required Inputs

- [Threat model](../../kata-containers/docs/threat-model/threat-model.md) and
  [hypervisors](../../kata-containers/docs/hypervisors.md).
- [Architecture](../../kata-containers/docs/design/architecture/README.md),
  [SECURITY.md](../../kata-containers/SECURITY.md), [tests](../../kata-containers/tests/README.md).
- [versions.yaml](../../kata-containers/versions.yaml): hypervisor, kernel and
  virtiofsd versions. Resolve before any advisory applicability claim.

## Deciding Sources

| Area | Start here |
|---|---|
| Agent RPC definitions | [agent.proto](../../kata-containers/src/libs/protocols/protos/agent.proto) |
| Guest agent | [src/agent](../../kata-containers/src/agent) |
| Agent policy engine and defaults | [src/agent/policy](../../kata-containers/src/agent/policy), [src/kata-opa](../../kata-containers/src/kata-opa) (`allow-all.rego`, `allow-all-except-exec-process.rego`, `allow-set-policy.rego`) |
| Policy generation | [src/tools/genpolicy](../../kata-containers/src/tools/genpolicy) |
| Go shim and annotations | [src/runtime](../../kata-containers/src/runtime), [oci/utils.go](../../kata-containers/src/runtime/pkg/oci/utils.go) |
| Rust shim | [src/runtime-rs](../../kata-containers/src/runtime-rs) |
| In-process VMM | [src/dragonball](../../kata-containers/src/dragonball) |

## Attacker Tiers

Container workload (including guest root), image author, pod spec author
(annotations), host or orchestrator (trusted in standard mode, untrusted in
confidential-containers mode).

## Trust Assumptions to Verify

- In standard mode the host is trusted and the agent API is reachable by the
  shim; the policy matters most in confidential mode where the host is untrusted.
- Pod annotations can change VM configuration; which are allowed depends on
  runtime configuration (enable_annotations).

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| kata-POL-001 | P0 | The default agent policy for each deployment mode is identified; permissive defaults are reported as configuration hazards. | `kata-opa`, image build |
| kata-POL-002 | P0 | Every agent RPC is policy-gated in confidential mode, including exec, copy-file and set-policy. | `src/agent/policy`, `agent.proto` |
| kata-ANN-001 | P0 | Annotations that change hypervisor path, kernel, or devices are rejected unless explicitly allowed. | `oci/utils.go`, runtime-rs config |
| kata-FS-001 | P1 | Shared filesystems (virtio-fs) keep the guest inside the container rootfs and volumes. | virtiofsd config, shared-fs setup |
| kata-DEV-001 | P1 | Device passthrough is limited to configured devices. | device handling in both runtimes |
| kata-DB-001 | P1 | Dragonball's in-process VMM confines guest-driven faults from crashing the shim. | `src/dragonball` |
| kata-VER-001 | P1 | Resolved hypervisor and guest kernel versions include relevant fixes. | `versions.yaml` |

## Evidence Gaps

Hypervisor binaries and guest images are built separately; runtime cases need a
Kubernetes or containerd lab with KVM and, for confidential mode, TDX or SEV-SNP.
