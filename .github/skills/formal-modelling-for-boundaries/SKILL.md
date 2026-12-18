---
name: formal-modelling-for-boundaries
user-invocable: false
description: >
  Decide when and how to model a compartment boundary formally, and run the model-to-test loop: TLA+ and P
  for state machines and concurrency, Tamarin and ProVerif for protocols and attestation, Kani and Verus for
  Rust implementations, seL4 as the reference point for what full verification buys, and Specular for agentic
  TLA+ bug finding. Gives per-category modelling targets, a step-by-step procedure for an LLM agent to write
  and check a spec without fooling itself, and the workflow that turns a counter-example into a concrete
  reproducer. Use it when a gate has a non-trivial state machine, concurrency with an untrusted party, or a
  protocol (attestation, sealing, migration). Do NOT use it to enumerate gates (use
  trust-boundary-interface-audit), to fuzz a parser (use boundary-fuzzing), or to score results (use
  severity-triage-cbss).
---

# Formal modelling for boundaries

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `formal-modelling-for-boundaries.internal.md` from it.

## 1. Scope and mental model

- **Why model a boundary.** Classes that depend on *sequences* and *interleavings* are where testing samples
  thinly: G3 (order and state machine), O1 (double fetch), O2 (ownership of shared objects), E1/E2
  (scheduling and event injection in Shield targets), A3 (delegation and revocation), L1-L4 (attestation,
  snapshot uniqueness, sealing/rollback, teardown). A model lets the checker play the untrusted side
  exhaustively within a bound.
- **The one modelling rule.** The untrusted party is a nondeterministic environment: any enabled action, at
  any time, with any type-correct value. The trusted party is modelled from the code or spec. Invariants are
  the boundary promise (secrecy V1, integrity V2, authority V3, monitor integrity V4).
- **Archetype changes the attacker process.**
  - Contain: the attacker is the guest/container/module; it issues gate calls and writes shared memory.
  - Shield (every TEE form): the attacker is the resource manager; it also schedules, pages, injects events,
    answers calls and owns allocation. VeriSMo had to verify an SEV-SNP security module against a hypervisor
    that can interrupt it and change hardware state at any time [12].
  - Intra: both peers may be attackers; model mutual distrust.
- **Proof scope is a finding surface.** Even seL4, whose proof states the kernel behaves exactly as specified
  [9], shipped a 2026 release fixing issues in unverified configurations and in code outside the proofs' scope
  [9]. Always list what a model or proof does not cover.

## 2. Where it applies (by compartment category)

| Category | What to model | Invariants worth checking | Tool fit | Public reference |
|---|---|---|---|---|
| process | runtime setup/exec sequence (namespaces, mounts, fd closing, pivot), container lifecycle, agent tool-approval flows | no host fd or path reachable after exec (G2/A1); policy applied before first untrusted instruction (P1) | TLA+, P | Leaky Vessels leaked-fd class [13] |
| vm | virtqueue descriptor ownership and device state machines; VMM API lifecycle; snapshot/restore | device never reads a descriptor after returning it (O2/L4); restored clones never share secrets (L2) | TLA+, Kani for Rust VMMs | Kani harnesses for Firecracker virtio and rate limiter [6] |
| tee | page/granule ownership state machines (private/shared/validated), monitor calls, paravisor/SVSM concurrency, attestation and sealing protocols | a page is never simultaneously private to the TEE and writable by the host (O2); evidence binds to the measured state (L1); sealed state cannot be rolled back (L3) | TLA+/P for state machines; Tamarin/ProVerif for attestation; Verus/Kani for Rust monitors | Arm CCA firmware verification [10]; VeriSMo [12]; ProVerif models of TDX and CCA attestation [11] |
| language | bounds-check and translation invariants of a sandboxing compiler; verifier soundness rules | every memory access stays inside the sandbox region (P5/G1) | proof assistants, Kani for Rust runtimes | provably-safe Wasm sandboxing [14] |
| intra | capability or handle passing between compartments; callback protocols | a compartment never obtains authority it was not granted (A3/G2) | TLA+, P | CHERI capability model [15] |

## 3. Hunt checklist

### 3.1 Decide whether to model (decision table)

| Signal from the audit or fuzzing | Model? | Which tool |
|---|---|---|
| Gate has more than about five states or an error/abort path that frees shared objects | yes | TLA+ or P |
| Two parties write the same object, or the attacker controls scheduling/interrupts | yes | TLA+ (interleavings) |
| Cryptographic protocol, attestation evidence/appraisal, key release | yes | Tamarin or ProVerif |
| Rust component with a crisp local invariant (parse never panics, index in range, rate bound) | yes | Kani (bounded, automatic) |
| Rust component where you need functional correctness for all inputs | if budget allows | Verus |
| Single-message parser with no state | no | boundary-fuzzing |
| Microarchitectural or physical effects | no (out of these tools' scope; ProVerif-style symbolic models assume perfect crypto and exclude side channels [11]) | hardware-side-channel-fault |

### 3.2 Write the spec (procedure for an LLM agent)

1. **Pick one row** from the boundary inventory. Write a one-paragraph modelling brief: parties, shared
   objects, actions per party, the promise in one sentence, what is abstracted away. Specular's agent
   workflow also starts from a code-analysis brief before generating a spec [7].
2. **Name state variables after code objects** (`ghcb.exit_info`, `rmp[pfn].validated`, `vq.desc[i].owner`) so
   traces map back to code.
3. **Model the untrusted side first and widest.** One action per thing it can do, guarded only by what the
   hardware or monitor really enforces. Do not import the trusted side's checks into the attacker's guards;
   that assumes the result.
4. **Model the trusted side from code, including error paths.** Every early return, retry, timeout and abort
   is an action. Missing error paths are the most common reason a model "proves" a buggy system safe.
5. **Write invariants as the promise**, not as code assertions: ownership uniqueness, no secret in
   attacker-readable state, authority never exceeds grant, monotonic counters never decrease.
6. **Bound small, then grow.** Two vCPUs/clients, two to three pages or descriptors, small integer domains.
   Model-check (TLC for TLA+ [1]; the P checker explores message interleavings and failures [2]).

### 3.3 Check that the spec is not vacuous

7. **Reachability probes.** For every action, add a temporary "this action never happens" invariant and
   confirm the checker violates it. An action that never fires means the guards are wrong.
8. **Mutation test the model.** Delete one trusted-side check that the code has; the checker must now find a
   violation. If it does not, the invariant is too weak.
9. **Deadlock and stuttering.** A model that deadlocks early satisfies every safety invariant; check
   deadlock freedom or add explicit termination states.
10. **Symmetry and abstraction review.** Every reduction (symmetry sets, abstracted values, bounded queues)
    gets a sentence on why it cannot hide the bug class you are looking for.

### 3.4 Counter-example to test case

11. **Read the trace as a gate-call sequence.** Each attacker step becomes a harness action (call, write to
    shared field, inject event, reply value); each trusted step is the expected code path.
12. **Replay against the implementation** with the boundary-fuzzing harness, deterministic scheduling where
    possible (single-step or pinned threads). Specular follows the same arc: it model-checks agent-written
    TLA+ specs and reproduces violations at code level [7].
13. **Classify the outcome.**
    - Reproduces: a candidate finding; label class and direction, then severity-triage-cbss.
    - Does not reproduce: either the model is wrong (fix it and re-run step 7-10) or the code enforces a check
      the model lacks (add it; record as a confirmed invariant).
    - Reproduces only with a stronger attacker than the baseline: record as `AP:X` or out of model (R5).
14. **Turn the violated invariant into a regression check**: a Kani harness for Rust code (Firecracker runs
    27 in CI [6]), a P monitor (PObserve checks logs against P specifications [2]) or a unit test.

### 3.5 Protocols and attestation (L1)

15. **Roles first.** Use the RATS roles (attester, verifier, relying party; evidence, endorsements,
    attestation results) to name parties and messages [16].
16. **Properties.** Authentication of evidence to a measured state, freshness (nonce binding), binding of
    evidence to the channel that releases secrets, correct appraisal policy. ProVerif modelling of TDX and CCA
    attestation found specification ambiguities and a TCB claim that did not hold, later fixed [11].
17. **Model checks.** Tamarin supports multiset rewriting or process-calculus models with first-order
    properties over timepoints [3]; ProVerif performs symbolic analysis in the Dolev-Yao style [4].
18. **Then go below the symbolic model.** Symbolic proofs assume perfect cryptography and exclude side
    channels [11]; hand the residual to hardware-side-channel-fault and firmware-boot-attestation-chain.

## 4. Tools and harnesses

| Tool | Link | Good for | Licence (if stated) |
|---|---|---|---|
| TLA+ / TLC | [1] | state machines, interleavings, ownership protocols | see site |
| P | [2] | communicating state machines; checker explores interleavings and failures; PObserve runtime monitors | MIT [2] |
| Tamarin | [3] | security protocols, attestation; attack graphs on violation | see site |
| ProVerif | [4] | symbolic protocol verification (Dolev-Yao) | see site |
| Kani | [5][6] | bounded model checking of Rust: panics, overflow, UB, user assertions | see repo |
| Verus | [8] | deductive verification of Rust systems code | see repo |
| Specular | [7] | agents write TLA+ specs and invariants from code, model-check, confirm bugs at code level; CI mode | Apache-2.0 [7] |
| seL4 | [9] | reference point for end-to-end kernel verification and its scope limits | see site |
| CCC formal-spec-TEE | [11] | ProVerif models of TDX and CCA attestation to start from | see repo |

**Specular notes.** It runs a skill sequence (code-analysis, spec-generation, harness-generation,
validation-workflow, bug-confirmation) with supported coding agents and can import existing TLA+ models
[7]. Its README warns that model providers may block the bug-replay phase as a cyber risk and suggests a
hybrid configuration [7]; plan for that in automated pipelines. Run only on code you are authorised to test.

## 5. Severity notes

- A model violation is a hypothesis until reproduced (step 12). Never score a trace alone.
- When a violation reproduces, CBSS `CX` counts extra *undisclosed bugs*, not extra model steps; a long trace
  with no extra bug is still `CX:0`.
- A violation that needs the attacker to do something the published model excludes (host DoS in the Linux
  CoCo model [17], physical replay where the vendor excludes physical DRAM attacks) is Advisory (`TM:E`,
  rule R5).
- Specification-level findings (ambiguity, a claimed TCB that does not hold) are reportable even without a
  code bug; report to the specification owner and record `BR:H` or `BR:P` by scope.

## 6. Public case studies

1. Arm CCA: the Realm Management Monitor firmware was verified, including concurrency, relaxed memory and an
   untrusted host controlling allocation [10].
2. VeriSMo: Verus-verified SEV-SNP security module; verification exposed a requirement overlooked by AMD SVSM
   [12].
3. TDX and CCA attestation in ProVerif: ambiguities and a TCB issue reported to vendors and fixed [11].
4. Kani in Firecracker: a rate-limiter rounding bug and virtio conformance checked by proof harnesses [6].
5. Provably-safe Wasm sandboxing: verified compilation for sandbox isolation [14].
6. seL4: proof scope and a 2026 audit of code outside it [9].
7. Specular: agentic TLA+ bug finding with a public list of bugs found [7].

## 7. Hand-offs

- Need the gate list or a state machine extracted from code -> **trust-boundary-interface-audit**.
- Replay a counter-example, or stress what the model abstracts -> **boundary-fuzzing**.
- Lab platform for replay (FVP, QEMU, CVM host) -> **research-labs-emulation**.
- Attestation and boot chain depth -> **firmware-boot-attestation-chain**; TEE specifics -> **tee-security**.
- Reproduced violation -> **severity-triage-cbss** -> **variant-analysis** (same invariant in other
  implementations) -> **disclosure-patch-review**.
- Peer review of the model and its abstractions -> **redteam-adversarial-review**.

## 8. Sources

1. TLA+ (Lamport): https://lamport.azurewebsites.net/tla/tla.html
2. P language: https://github.com/p-org/P
3. Tamarin prover: https://tamarin-prover.com/
4. ProVerif: https://bblanche.gitlabpages.inria.fr/proverif/
5. Kani: https://github.com/model-checking/kani
6. Kani in Firecracker: https://model-checking.github.io/kani-verifier-blog/2023/08/31/using-kani-to-validate-security-boundaries-in-aws-firecracker.html
7. Specular: https://github.com/specular-org/Specular
8. Verus: https://github.com/verus-lang/verus
9. seL4: https://sel4.systems/
10. Design and Verification of the Arm CCA (OSDI 22): https://www.usenix.org/conference/osdi22/presentation/li
11. CCC formal specification of TEE attestation (TDX, CCA): https://github.com/CCC-Attestation/formal-spec-TEE/blob/main/README.md
12. VeriSMo (OSDI 24): https://www.usenix.org/conference/osdi24/presentation/zhou
13. runc GHSA-xr7r-f8xq-vfvv (Leaky Vessels): https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv
14. Provably-safe multilingual sandboxing with WebAssembly (USENIX Security 22): https://www.usenix.org/conference/usenixsecurity22/presentation/bosamiya
15. CHERI: https://www.cl.cam.ac.uk/research/security/ctsrd/cheri/
16. RFC 9334 RATS architecture: https://www.rfc-editor.org/rfc/rfc9334
17. Linux CoCo (SNP/TDX) threat model: https://docs.kernel.org/security/snp-tdx-threat-model.html
