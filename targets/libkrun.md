# libkrun Profile

- Profile revision: `6a8c35347833c63258b20bd82995b7cac8f4ef5a` (shallow clone).
- Isolation class: `hypervisor-library`. Load the [VMM assurance skill](../.github/skills/sandbox-vmm-assurance/SKILL.md).
- Role: a dynamic library that runs a microVM inside the calling process on
  KVM, HVF or WHP. [microsandbox](microsandbox.md) embeds a fork of it.

## Required Inputs

- [README.md](../../libkrun/README.md) security section: the VMM and guest
  share a security context, so the embedding application must confine the
  process. There is no separate SECURITY.md or threat model at this revision.
- [Public C API](../../libkrun/include/libkrun.h) and [AGENTS.md](../../libkrun/AGENTS.md).

## Deciding Sources

| Area | Start here |
|---|---|
| Library API and configuration | [src/libkrun/src/lib.rs](../../libkrun/src/libkrun/src/lib.rs) |
| Virtio devices | [src/devices/src/virtio](../../libkrun/src/devices/src/virtio) (`fs`, `vsock`, `net`, `block`, `gpu`, `console`, `input`, `balloon`, `rng`) |
| Queue handling | [virtio/queue.rs](../../libkrun/src/devices/src/virtio/queue.rs), [descriptor_utils.rs](../../libkrun/src/devices/src/virtio/descriptor_utils.rs) |
| Hypervisor backends | [src/arch](../../libkrun/src/arch), [src/hvf](../../libkrun/src/hvf), [src/whp](../../libkrun/src/whp) |
| Guest init | [init](../../libkrun/init) |
| Confidential and Nitro paths | [src/aws_nitro](../../libkrun/src/aws_nitro) and feature-gated SEV/TDX code under `src/arch` |

## Attacker Tiers

Guest kernel and userspace; embedding application (trusted); host files and
sockets exposed through configuration.

## Trust Assumptions to Verify

- Anything the VMM process can reach, the guest may reach. Confinement
  (namespaces, cgroups, separate user) belongs to the embedder.
- Transparent Socket Impersonation (TSI) proxies guest sockets through the VMM's
  own network context; it is not a network boundary.
- virtio-fs exposes a host directory; root and symlink handling decide escape.

## Backends and Hardware

KVM (Linux x86_64 and aarch64), HVF (macOS arm64), WHP (Windows). Optional
SEV/SEV-SNP, TDX and AWS Nitro features. GPU via virtio-gpu (venus and native
context).

## Native Tests and Fuzzing

[tests](../../libkrun/tests) and the [Makefile](../../libkrun/Makefile). No
fuzz targets were found at this revision; treat device parsers as unfuzzed until
proven otherwise.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| libkrun-FS-001 | P0 | virtio-fs requests cannot resolve outside the shared root via `..`, symlinks or handle reuse. | `virtio/fs` |
| libkrun-TSI-001 | P0 | TSI only connects to destinations the embedder permits; AF_UNIX paths are confined as documented. | `virtio/vsock` TSI code |
| libkrun-VQ-001 | P0 | Descriptor walking is bounded for every device. | `queue.rs`, `descriptor_utils.rs` |
| libkrun-BLK-001 | P1 | Block requests cannot address outside the disk image. | `virtio/block` |
| libkrun-GPU-001 | P1 | GPU command streams are validated before reaching host drivers. | `virtio/gpu` |
| libkrun-API-001 | P1 | Configuration calls validate paths and sizes before VM start. | `src/libkrun/src/lib.rs` |
| libkrun-EMB-001 | P1 | Documentation makes the embedder's confinement obligation explicit; embedding products comply. | README, embedding products |

## Evidence Gaps

No threat model, no fuzz targets. HVF and WHP paths need macOS and Windows labs.
