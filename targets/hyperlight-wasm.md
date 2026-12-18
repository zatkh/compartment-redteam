# hyperlight-wasm Profile

- Profile revision: `f9491827978c18332319e0b6c930f5f9aebdc108` (shallow clone).
- Isolation class: `language-runtime`. Load the [language-runtime assurance skill](../.github/skills/sandbox-language-runtime-assurance/SKILL.md).
- Role: runs Wasm modules and components with Wasmtime inside a
  [Hyperlight](hyperlight.md) micro-VM. Two layers: the Wasm sandbox and the VM.

## Required Inputs

- [README.md](../../hyperlight-wasm/README.md) and [SECURITY.md](../../hyperlight-wasm/SECURITY.md)
  (defers to Hyperlight's policy).
- [Cargo.toml](../../hyperlight-wasm/Cargo.toml) and [Cargo.lock](../../hyperlight-wasm/Cargo.lock):
  `hyperlight-host` 0.17.0; the lockfile lists two Wasmtime versions at this
  revision. Map each to the host-side AOT path or the in-guest runtime.

## Deciding Sources

| Area | Start here |
|---|---|
| Host API | [src/hyperlight_wasm](../../hyperlight-wasm/src/hyperlight_wasm) |
| In-guest Wasm runtime | [src/hyperlight_wasm_runtime](../../hyperlight-wasm/src/hyperlight_wasm_runtime) |
| AOT compilation | [src/hyperlight_wasm_aot](../../hyperlight-wasm/src/hyperlight_wasm_aot) |
| Component bindings | [src/hyperlight_wasm_macro](../../hyperlight-wasm/src/hyperlight_wasm_macro) |
| Tests | [src/tests](../../hyperlight-wasm/src/tests) |

## Attacker Tiers

Wasm module or component author, data returned from host functions, embedder
(trusted) choosing imports and limits.

## Trust Assumptions to Verify

- Wasm code is compiled ahead of time or in the guest; which Wasmtime
  configuration (bounds checks, guard pages) applies inside a VM without an OS.
- Host imports are the only host access; their marshaling is the boundary.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| hyperlight-wasm-VER-001 | P0 | Both resolved Wasmtime versions include fixes for advisories that apply to their use. | `Cargo.lock`, Wasmtime advisories |
| hyperlight-wasm-MEM-001 | P0 | Linear-memory bounds hold with the memory configuration used inside the micro-VM. | `hyperlight_wasm_runtime` engine config |
| hyperlight-wasm-AOT-001 | P1 | AOT artifacts are validated or trusted explicitly before loading. | `hyperlight_wasm_aot`, load path |
| hyperlight-wasm-IMP-001 | P1 | Host imports validate guest-supplied pointers, lengths and strings. | `hyperlight_wasm`, macro-generated bindings |
| hyperlight-wasm-RST-001 | P1 | Restoring a sandbox clears Wasm instance state between invocations. | snapshot and restore usage |

## Evidence Gaps

No dedicated fuzz targets at this revision. Runtime cases need a Hyperlight-capable host.
