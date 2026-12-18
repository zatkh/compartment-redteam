# Hyperlight Profile

- Profile revision: `73f8f3ef9d3df1b699387e787f2dd1548fba56b5` (shallow clone).
- Isolation class: `hypervisor-library`. Load the [VMM assurance](../.github/skills/sandbox-vmm-assurance/SKILL.md)
  and [language-runtime assurance](../.github/skills/sandbox-language-runtime-assurance/SKILL.md) skills.
- Role: embeddable function-level micro-VM host. Guests run without an OS and
  reach the host only through registered host functions. Base for
  [hyperlight-wasm](hyperlight-wasm.md), [hyperlight-js](hyperlight-js.md) and
  [hyperlight-sandbox](hyperlight-sandbox.md).

## Required Inputs

- [docs/security.md](../../hyperlight/docs/security.md): threat model. Notes that
  the guest binary is parsed and loaded into memory outside the hypervisor
  boundary, so embedders must bound inputs before loading.
- [Security guidance for developers](../../hyperlight/docs/security-guidance-for-developers.md):
  host-function design, FlatBuffer verification and fuzzing expectations.
- [SECURITY.md](../../hyperlight/SECURITY.md).

## Deciding Sources

| Area | Start here |
|---|---|
| Hypervisor backends and exits | [hyperlight_host/src/hypervisor](../../hyperlight/src/hyperlight_host/src/hypervisor) |
| Shared memory and layout | [hyperlight_host/src/mem](../../hyperlight/src/hyperlight_host/src/mem) |
| Host-function registration and dispatch | [hyperlight_host/src/func](../../hyperlight/src/hyperlight_host/src/func) |
| Sandbox lifecycle, snapshot and restore | [hyperlight_host/src/sandbox](../../hyperlight/src/hyperlight_host/src/sandbox) |
| Wire schema | [src/schema](../../hyperlight/src/schema), [hyperlight_common](../../hyperlight/src/hyperlight_common) |
| Guest side | [hyperlight_guest](../../hyperlight/src/hyperlight_guest), [hyperlight_guest_bin](../../hyperlight/src/hyperlight_guest_bin) |
| Windows surrogate process | [hyperlight_surrogate](../../hyperlight/src/hyperlight_host/src/hyperlight_surrogate) |

## Attacker Tiers

Guest binary author, guest code at runtime, data passed to host functions,
embedder (trusted) who chooses host functions and limits.

## Trust Assumptions to Verify

- Host functions run with the embedder's full privileges; their safety is the
  embedder's obligation.
- Guest binary parsing happens in the host process before VM isolation applies.
- FlatBuffer messages from the guest must be verified before decoding.

## Backends and Hardware

KVM and MSHV on Linux, WHP on Windows (with a surrogate process). Check the
current README for other platforms and architectures before planning labs.

## Native Tests and Fuzzing

Cargo-fuzz targets in [fuzz/fuzz_targets](../../hyperlight/fuzz/fuzz_targets)
(`guest_call`, `host_call`, `host_print`, `guest_trace`, `virtq_malformed`,
`virtq_memory`, `virtq_roundtrip` and others). Recipes are in the
[Justfile](../../hyperlight/Justfile); read it before running anything.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| hyperlight-MSG-001 | P0 | Every guest-to-host message is verified before decoding; malformed buffers fail without host panic. | `func`, `schema`, `host_call` fuzz target |
| hyperlight-MEM-001 | P0 | Guest-controlled offsets and lengths in shared memory cannot address host memory outside the sandbox region. | `mem` |
| hyperlight-EXIT-001 | P0 | Unexpected VM exits and I/O ports terminate the call safely on every backend. | `hypervisor` |
| hyperlight-LOAD-001 | P1 | Oversized or malformed guest binaries are rejected before large host allocation. | guest loading in `sandbox`, `mem` |
| hyperlight-VQ-001 | P1 | Virtqueue structures shared with the guest are bounds-checked. | virtq code and fuzz targets |
| hyperlight-RST-001 | P1 | Restore returns guest memory to the snapshot; no data persists across calls meant to be isolated. | `sandbox` snapshot and restore |
| hyperlight-CNL-001 | P2 | Cancellation and timeouts stop guest execution and leave the sandbox reusable or poisoned as documented. | interrupt handling in `hypervisor` |

## Evidence Gaps

KVM, MSHV and WHP behavior needs matching hosts. Shallow history.
