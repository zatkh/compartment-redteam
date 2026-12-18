# microsandbox Profile

- Profile revision: `60c69de88cc2e09b4414973e969fde1da3ebdc21` (shallow clone).
- Isolation class: `microvm-platform`. Load the [VMM assurance](../.github/skills/sandbox-vmm-assurance/SKILL.md)
  and [orchestration assurance](../.github/skills/sandbox-orchestration-assurance/SKILL.md) skills.
- Role: microVM sandbox platform with CLI, SDKs, OCI images, volumes, network
  policy, secrets and snapshot/fork, built on the libkrun fork `msb_krun`.

## Required Inputs

- [SECURITY.md](../../microsandbox/SECURITY.md): in-scope classes (escape,
  sandbox-to-sandbox isolation, egress bypass, secret leakage, snapshot leakage,
  control-plane auth) and exclusions.
- [Cargo.toml](../../microsandbox/Cargo.toml): `msb_krun = "=0.1.40"` at this
  revision. Compare with the [libkrun profile](libkrun.md) only after mapping the fork.

## Deciding Sources

| Area | Start here |
|---|---|
| VM runtime and lifecycle | [crates/runtime](../../microsandbox/crates/runtime) |
| Network policy and egress | [crates/network](../../microsandbox/crates/network) |
| Images and volumes | [crates/image](../../microsandbox/crates/image), [crates/filesystem](../../microsandbox/crates/filesystem) |
| Guest agent and host protocol | [crates/agentd](../../microsandbox/crates/agentd), [crates/protocol](../../microsandbox/crates/protocol), [crates/vsock](../../microsandbox/crates/vsock) |
| CLI and control | [crates/cli](../../microsandbox/crates/cli) |
| State | [crates/db](../../microsandbox/crates/db), [crates/migration](../../microsandbox/crates/migration) |

## Attacker Tiers

Guest workload, OCI image author, other sandbox on the same host, local host
user reaching control sockets, SDK caller.

## Trust Assumptions to Verify

- Isolation inherits libkrun's model: the VMM process context is reachable from
  the guest, so host-side confinement of that process matters.
- Secrets must not enter guest memory if the design claims host-side injection.
- Snapshot and fork must not leak memory or secrets between sandboxes.

## Backends and Hardware

Linux KVM, macOS HVF and Windows WHP through `msb_krun`; x86_64 and aarch64.

## Native Tests and Fuzzing

[crates/testing](../../microsandbox/crates/testing) and [examples/rust](../../microsandbox/examples/rust)
(network policy, secrets, snapshot and fork examples). No fuzz targets were found.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| microsandbox-NET-001 | P0 | Guest traffic cannot bypass the egress policy through TSI, DNS or alternate socket families. | `crates/network`, `msb_krun` TSI |
| microsandbox-SEC-001 | P0 | Secrets declared host-side never appear in guest memory, environment or files. | secret injection path |
| microsandbox-VOL-001 | P0 | Volume and bind mounts stay rooted; symlinks cannot reach host paths. | `crates/filesystem` |
| microsandbox-FORK-001 | P0 | Forked and restored sandboxes do not share writable memory, entropy or credentials. | runtime snapshot and fork |
| microsandbox-CTL-001 | P0 | Control sockets and agent channels are reachable only by the owning user. | `crates/protocol`, socket permissions |
| microsandbox-IMG-001 | P1 | Image pulls verify digests as documented; layer extraction cannot write outside the rootfs. | `crates/image` |
| microsandbox-ISO-001 | P1 | One sandbox cannot observe or signal another. | runtime process model |

## Evidence Gaps

`msb_krun` source is a crate dependency, not a sibling checkout; fetch it only
with approval. Runtime cases need Linux KVM, macOS or Windows labs.
