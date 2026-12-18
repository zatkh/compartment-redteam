---
name: sandbox-language-runtime-assurance
description: "Use for Wasm and embedded language-runtime targets (Wasmtime, hyperlight-wasm, hyperlight-js, hyperlight-sandbox guests): compiler and linear-memory bounds, host imports and WASI capabilities, value marshaling, traps, fuel and epochs, instance reuse and engine pinning."
user-invocable: false
---

# Wasm and Language Runtime Assurance

The guest module or script is untrusted. The runtime's compiler or interpreter,
its host bindings and the embedder's granted capabilities form the boundary.
When the runtime itself runs inside another boundary (for example a Hyperlight
micro-VM), evaluate both layers and record which one decides each case.

Knowledge base: use section 5 of the [hunt playbooks](../sandbox-vuln-kb/reference/hunt-playbooks.md)
and seed variants for the `host-function` and `interpreter-object` interfaces.
Published interpreter-level sandboxes (vm2, smolagents, Pyodide-based tools)
broke repeatedly, so never treat a language runtime alone as the boundary.

## Source Map

1. **Compilation and execution**: compiler tiers (for example Cranelift, Winch,
   an interpreter, or a bytecode VM such as QuickJS), how bounds and type checks
   are emitted, and configuration that disables them.
2. **Memory model**: linear memory reservation, guard regions, bounds-check
   elimination, table and indirect-call checks, stack limits, and memory
   zeroing or reset between instances.
3. **Host boundary**: every host import, binding or registered host function,
   how arguments and results are marshaled (component model, FlatBuffers, JSON),
   and how errors, traps and panics cross it.
4. **Capabilities**: WASI preopens, sockets, HTTP and clocks; file and network
   capabilities granted by the embedding product; allowlist matching.
5. **Resource limits**: fuel, epochs, wall-clock and CPU monitors, memory and
   instance limits, and whether limits cover time spent in host calls.
6. **Instance lifecycle**: pooling, snapshot and restore, state that survives
   reuse, and cross-tenant reuse of one engine or sandbox.
7. **Engine provenance**: the exact runtime version each embedding product
   resolves in its lockfile, and whether its security fixes are present.

## Case Families

| Family | Invariant to test | Typical oracle |
|---|---|---|
| LR-01 Memory bounds | Guest loads/stores cannot leave linear memory under any supported configuration. | Upstream fuzzers and spec tests; configuration recorded. |
| LR-02 Control flow | Indirect calls and tables enforce type and bounds checks. | Spec and fuzz tests; trap result. |
| LR-03 Host marshaling | Malformed arguments, lengths and strings from the guest are rejected before host use. | Host-function fuzz target; verifier or validation source. |
| LR-04 Capability scope | File, socket and HTTP access stays within granted preopens and allowlists. | Canary outside preopen; denied host and method. |
| LR-05 Limits | Fuel, epoch or monitor limits stop guests, including during host calls. | Bounded loop test; time to interruption. |
| LR-06 Reuse | Memory, globals and host state do not leak between instances or restores. | Marker written in one run is absent in the next. |
| LR-07 Engine version | Embedded runtime versions include relevant security fixes. | Lockfile resolution against advisories with applicability. |
| LR-08 Embedder misuse | Unsafe APIs and broad host functions are flagged as embedder obligations. | Documented guidance versus product usage. |

## Rules

- A guest trap, compile error or resource-limit stop is expected behavior, not
  a vulnerability. Look for host-memory access, capability escape, cross-instance
  leakage or host panic/abort caused by guest input.
- Respect the runtime's own vulnerability definitions (for example Wasmtime's
  documentation on what counts as a security bug) when classifying findings.
- Spectre-class and timing claims need a hardware lab and are not source-provable.
