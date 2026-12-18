# Wasmtime Profile

- Profile revision: `1bde3f9423234fe9e725ff55288d995e144b971b` (shallow clone).
- Isolation class: `language-runtime`. Load the [language-runtime assurance skill](../.github/skills/sandbox-language-runtime-assurance/SKILL.md).
- Role: WebAssembly runtime with Cranelift, Winch and the Pulley interpreter,
  WASI and the component model. Embedded by [hyperlight-wasm](hyperlight-wasm.md)
  and [hyperlight-sandbox](hyperlight-sandbox.md).

## Required Inputs

- [docs/security.md](../../wasmtime/docs/security.md): sandboxing model and
  defense in depth (guard regions, stack guards, memory zeroing, Spectre mitigations).
- [What is considered a security vulnerability](../../wasmtime/docs/security-what-is-considered-a-security-vulnerability.md):
  use it to classify every finding.
- [Vulnerability runbook](../../wasmtime/docs/security-vulnerability-runbook.md),
  [SECURITY.md](../../wasmtime/SECURITY.md), [fuzzing guide](../../wasmtime/docs/contributing-fuzzing.md).

## Deciding Sources

| Area | Start here |
|---|---|
| Runtime VM, memories, tables, instances | [crates/wasmtime/src/runtime/vm](../../wasmtime/crates/wasmtime/src/runtime/vm) |
| Pooling allocator | [pooling.rs](../../wasmtime/crates/wasmtime/src/runtime/vm/instance/allocator/pooling.rs) |
| Code generation | [cranelift/codegen](../../wasmtime/cranelift/codegen), [crates/cranelift](../../wasmtime/crates/cranelift) |
| WASI | [crates/wasi](../../wasmtime/crates/wasi), [crates/wasi-http](../../wasmtime/crates/wasi-http) |

## Attacker Tiers

Wasm module or component author; embedder (trusted) choosing configuration and host functions.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| wasmtime-MEM-001 | P0 | Loads and stores stay in bounds for every memory configuration (guard size, 64-bit memories, bounds-check modes). | codegen bounds checks, runtime memory |
| wasmtime-CF-001 | P0 | Indirect calls check table bounds and signatures. | codegen, tables |
| wasmtime-WASI-001 | P0 | WASI path resolution stays within preopens including symlinks and `..`. | `crates/wasi` |
| wasmtime-HTTP-001 | P1 | wasi-http outgoing requests are subject to the embedder's hooks; header and authority handling is precise. | `crates/wasi-http` |
| wasmtime-POOL-001 | P1 | Pooled slots are reset between instances; no data leaks across reuse. | `pooling.rs` |
| wasmtime-LIM-001 | P1 | Fuel and epoch interruption stop guests, including during long host calls where supported. | runtime interruption |
| wasmtime-CMP-001 | P1 | Component-model lifting and lowering validate guest-provided values. | component runtime |

## Native Tests and Fuzzing

13 cargo-fuzz targets in [fuzz/fuzz_targets](../../wasmtime/fuzz/fuzz_targets),
including differential and component API fuzzing; continuous OSS-Fuzz coverage
per the README. Read the fuzzing guide for commands.

## Evidence Gaps

Shallow history. Spectre-class claims require hardware labs and are out of
source-review reach.
