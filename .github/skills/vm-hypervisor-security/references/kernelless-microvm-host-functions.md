# Kernel-less micro-VMs: the host-function boundary

Reference for **vm-hypervisor-security**. Public sources only.

## Model

A kernel-less micro-VM runs one purpose-built guest binary with no guest kernel or OS, embedded inside a host
application. Hyperlight is the public reference: a lightweight VMM embedded in applications to run untrusted
code in micro-VMs; guests are ELF binaries in `no_std` Rust or C; host and guest talk through typed function
calls; guests have no host filesystem or network access by default; `snapshot()` and `restore()` reset guest
memory so each call starts clean; it supports KVM and MSHV on Linux, WHP on Windows and HVF on macOS [1].

Consequences for the compartment model:

| Field | Value |
|---|---|
| Category / archetype | `vm` / `C` Contain; family `vm-microvm-vmm` |
| Boundary | the set of **host functions** the embedding application registers, plus the VMM's handling of guest exits |
| Direction | `OUT` (guest to host functions); `DEP` when a host function acts with the application's authority |
| Blast radius | `BR:F` (embedded framework); `F` is every tenant whose code shares the embedding process |

With no guest kernel, there is no syscall or device surface to speak of: the host functions are the whole
untrusted-to-trusted API. That makes the boundary small, and makes each host function as sensitive as a
hypercall handler.

## Hunt checklist

1. **Inventory host functions.** List every registered function, its parameter and return types, and what host
   authority it uses (the README example suggests database queries, configuration reads, external APIs [1]).
2. **Shape and provenance (`G1`, `G2`).** Lengths, offsets, string encodings and any guest-supplied pointer or
   handle. Call data crosses through guest-controlled memory or registers, so treat every host read of guest
   memory as a double-fetch candidate (`O1`).
3. **Confused deputy (`A1`).** Can guest arguments steer the host function's own authority (query injection,
   path selection, URL choice)? Apply trust-boundary-interface-audit's authority check.
4. **Order and re-entrancy (`G3`).** Host functions called before initialisation, after an error, recursively
   from a guest call, or concurrently on one sandbox.
5. **Replies (`G4`, `O3`).** What does the host write back: uninitialised buffer tails, error strings with host
   data, handles that outlive the call?
6. **Per-call reset (`L2`, `L4`).** `restore()` resets guest memory [1]; host-side state kept by host functions
   (caches, counters, open handles, per-sandbox maps) is not reset by it. If sandboxes are reused across
   callers or tenants, check that host-side state is reset too (sandbox-lifecycle-and-pool-security).
7. **Snapshots as input (`G1`, `P5`).** Treat loaded snapshots as untrusted unless their provenance is checked;
   the project's recent history includes provenance validation for snapshot overlays [1], a sign the maintainers
   see this as a boundary.
8. **Exit handling.** With no guest kernel, unexpected exits (I/O, MMIO, halts, exceptions) should be few;
   fuzz them per hypervisor backend and diff behaviour (multi-backend-sandbox-policy).
9. **Fuzzing.** The repository ships a `fuzz` directory [1]; extend it to the embedding application's own host
   functions (boundary-fuzzing).

## Severity notes

- A host-function bug that runs code in the host application is `OL:C`, `CAT:vm`, `BR:F`; `CD` counts any process
  confinement around the embedding application.
- A host function that leaks one tenant's data to the next caller is `L4` or `O3`, `DIR:LAT`.

## Sources

1. Hyperlight: https://github.com/hyperlight-dev/hyperlight
