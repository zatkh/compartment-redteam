# Oracle recipes by layer

Layers use the sandbox-vuln-kb taxonomy. Each recipe lists the cheapest test first.

| Layer | First test (cheap) | Stronger oracle | Notes |
|---|---|---|---|
| agent-harness / protocol-edge | Put a canary instruction in the untrusted channel (tool output, README, tool description); check whether the privileged action fires | A policy monitor logging every tool call and its argument provenance; injection corpora | The observable is an action, not text |
| os-process (local agent sandboxes, containers) | Write a file in the workspace that the host later reads or executes; check the host log | A file-provenance audit after the session; argument-grammar fuzzing on allow-listed commands; symlink/case-folding races | Uses the writable-root and config-file assumptions |
| language-runtime (Wasm, isolates, interpreters) | Call a host function with a boundary-length argument; flip shared memory between check and use | Sanitized host runtime; differential runs across two runtimes | Double fetch from shared memory is a timing bug |
| browser | Send a malformed or out-of-order IPC message from a compromised-renderer test harness | IPC fuzzing with sanitizers; handle and frame-identity confusion tests across processes | Assume the renderer is already compromised (test-build harness) |
| vmm (virtio, vsock agents, host helpers) | Malformed descriptor chain or path; a guest thread flips data during the host's processing | Snapshot fuzzing of devices with sanitizers; race harness for helper path resolution; clone-twice-and-diff | Host helpers (file sharing, relays, proxies) are frequent weak points |
| hypervisor | Nested-guest test of a hypercall or MSR or nested-state sequence | State-machine invariants on nested virtualisation state; model-checked transition sequences | Use nested virtualisation in a lab |
| tee (form: enclave) | Host-pointer arguments into exported calls (overlap, TOCTOU) | Enclave-side invariant checks; sanitizers in debug enclaves | Treat every host pointer as untrusted |
| tee (form: confidential-vm) | Guest handlers for host-injected exceptions or interrupts; page-state transitions | A model of page-state transitions; injected-event fuzzing on test hardware | The host is the attacker |
| tee (attestation, any form) | Feed the verifier altered, stale or replayed collateral (old TCB info, revoked certificates, mismatched measurements) | Differential checks between two verifiers on the same quote; nonce and freshness tests | The relying party's policy decides; test the decision, not only the quote parser |
| control-plane | Two test tenants: use or guess the other tenant's sandbox or session id; race create/delete/reuse calls | Clone-and-diff of pooled or warm sandboxes (leftover files, environment, tokens); differential authorisation across identities | Only your own test tenants; never shared or production pools |

## Oracles for logic bugs that never crash
| Oracle | Use it when | Reaches E3 when |
|---|---|---|
| Invariant monitor | The trusted side has a state machine (device queues, page states, session lifecycle) | The monitor fires on a reproducer run from a clean snapshot |
| Differential test | Two implementations or two versions should agree (parsers, verifiers, policies) | The outputs differ on one input, and the difference crosses the boundary |
| Model-checker counterexample | A protocol or concurrency claim (TLA+ or similar) | The counterexample trace is replayed against the real code and shows the same violation |
| Canary | Provenance or identity bugs (who wrote it, whose data it is) | The canary crosses the boundary or is acted on by the trusted side |
| Clone-and-diff | Uniqueness bugs after snapshot, restore or pooling | Two restores from one snapshot share RNG output, keys, nonces or tokens |
| Metamorphic test | No reference implementation exists | A relation that must hold (e.g. same request with the order of two independent fields swapped gives the same decision) breaks |

## Reproducibility rules
- Record the build hash, snapshot id, seed and exact command line for every E3 run.
- Re-run from a clean snapshot at least 3 times; report the success rate (E3 needs at least 2 of 3).
- For races, report the rate over at least 20 attempts and the conditions (CPU pinning, load).
- Keep the minimal reproducer separate from exploration scripts; the gate re-runs only the minimal one.
