# Labelling guide: compartment classes and CBSS fields

For human raters and for the LLM labeller (`scripts/llm_label.py` sends a condensed form of this guide).
Definitions live in `../taxonomy/compartment_model.yaml`; this guide covers how to decide.

## 0. Is it a boundary record?
Label `boundary_relevant: false` when the bug does not cross between compartments or between a compartment and
its monitor. Examples: a web-app XSS in an agent dashboard with no path to the host; a supply-chain
compromise of a package; a library bug found by a fuzzer. Keep it when an untrusted side reaches trusted
code or data across an isolation mechanism, even if the outcome is only a crash.

## 1. Archetype and direction (decide first, they constrain the class)

| Situation | Archetype | Direction |
|---|---|---|
| Guest, container, module, script or agent attacks the host, VMM, runtime or monitor | C | OUT |
| Guest user attacks its own guest kernel because the hypervisor mis-emulated or mis-checked something | C | IN (fan-out F1) |
| Host, hypervisor or OS attacks any TEE form: enclave (SGX, Keystone, VBS enclave), secure world (TrustZone TA/TEE OS, VTL1 trustlet), confidential VM/realm, coprocessor | S | IN (set cat=tee, form, rch) |
| A TEE's trusted side acts against its host (e.g. a TA abusing normal-world memory, Boomerang) | S | OUT; fan-out from `reach` (normal-world → F3) |
| Lower-privileged component inside a CVM (lower VMPL) receives data it should not | S | OUT (inside the CVM, the more privileged side leaked) |
| One guest, tenant, pod or client reaches another, or a shared service (xenstored, image store) | any | LAT |
| A privileged helper acts on attacker-supplied input (pygrub, image LABEL, agent tool call, docker socket) | C | DEP |

## 2. Class: name the mechanism, not the outcome
The class is **how** the boundary failed. The outcome goes into `ol`. Common confusions seen in the pilot
review (rules vs reviewer):

| Text says | Choose | Not | Why |
|---|---|---|---|
| "missing check" on a grant-table operation, crash or escalation | G1 | O2 | the gate failed to validate shape; O2 is for ownership or layout of the shared object itself (mappings, reference counts, page ownership) |
| "not preemptible", "long latency", "no limits", "resource leak", "not free memory" | S3 | G1/A1 | resource exhaustion is the mechanism |
| crash from a parse or emulation bug | G1 | S3 | S3 only when exhaustion is the mechanism |
| use-after-free, error path, restartable operation, ordering | G3 | G1 | sequence or state-machine fault |
| symlink, mount race, leaked fd, path traversal acted on by a privileged runtime | A1 (+O1 if a race, +G2 if provenance) | G2 alone | the runtime is a deputy with authority the container lacks |
| attacker-controlled path or working directory becomes the *policy root* | P2 | A1 | the policy state itself was set by the attacker |
| sanitiser, membrane, allow-list or deny-list bypass (vm2, CLI allow-lists) | P1 | G2 | incomplete mediation by the monitor |
| JIT or compiler miscompilation in an SFI/Wasm runtime | P5 | G1 | the compiler is part of the enforcement TCB |
| hypervisor trusts a value read back from a passed-through device | G4 | P1 | reply/return semantics from an untrusted party (Iago-style) |
| TLB/IOMMU flush missing, device not quarantined after deassignment, stale MMU state | L4 | S1 | stale authority after a lifecycle step |
| speculative or microarchitectural leak | S1 | O3 | substrate channel |
| voltage or clock glitching, Rowhammer, bus tampering that corrupts protected state | S4 (+ effect P5 or I1 as secondary) | S1 | substrate fault (v0.2); TM per implementation (R5) |
| interrupts, #VC/#VE, scheduling or paging driven by the host into a CVM/enclave | E1–E3 | G1 | environment control (only S, i.e. any TEE form, or malicious backends) |
| boot modules or memory not scrubbed, registers leak on exit | O3 | L4 | residue in a shared object; L4 if tied to teardown or reassignment |
| unverified image, library slice or measurement | L1 | P1 | measured ≠ running |
| nonce reuse, snapshot/restore, checkpoint/restore | L2 | G3 | uniqueness across lifecycle |
| rollback of sealed or stored state | L3 | L2 | at-rest integrity |
| permissive defaults, writable cgroupfs, excessive device permissions | P4 | S3 | misconfigured mechanism |
| hardware/firmware flaw that breaks the protection itself (RMP, INVD) | P5 | S1 | enforcement TCB, integrity rather than leakage |

## 3. Outcome level (`ol`) from the vendor's impact text
- **C**: code execution or authority as the target or its monitor (escape, privilege escalation, host root).
- **A**: read or modify protected assets without full control (memory of other guests, host files, keys).
- **P**: bounded leak or corruption, or one defence layer lost (empty files on host, policy bypass with no
  stated consequence, an unintended shared page whose contents nobody interprets).
- **V**: availability only.
Take the highest outcome the vendor **states**. Phrases such as "cannot be ruled out" or "cannot be
excluded" go to `ol_possible`; use them as `ol` only when nothing is stated, and set
`ol_basis: vendor-not-excluded`.

## 4. Fan-out (`f`)
F1 only the attacker's own compartment or one victim; F2 a group (a backend domain, one runtime process
serving many modules, one tenant); F3 every compartment on the host or device (hypervisor, dom0, host kernel,
secure-world OS, host-wide DoS); F4 fleet or relying parties (attestation forgery, control plane, cross-tenant
cloud services).

## 5. Modifiers
- **CD** count independent layers still standing after the exploit as described (jailer, seccomp, stub domain,
  SELinux). Only count what the advisory or deployment you score actually has.
- **CX** 1 when the source says another bug is needed.
- **AP** B baseline attacker for this compartment (guest kernel for a VM, container process, normal-world OS
  for a secure-world TEE, host for a CVM, host process for an enclave); X needs an extra foothold (compromised device model, privileged host user);
  U needs a victim action (pull a malicious image, open a malicious repository).
- **TM** I inside the declared threat model; G the model is silent; E explicitly excluded → reported as Advisory
  with no tier. Rule R5: read TM from the **specific implementation's** published security model, not from
  "TEE" in general. Examples: host denial of service is out of scope in the Linux CoCo threat model; Intel's
  memory-protection table lists no physical anti-replay for TDX and scalable SGX, while client SGX's memory
  encryption engine had freshness protection; pKVM does not guarantee guest availability.

## 6. Evidence and rationale
Quote at most 25 words from the input that justify `ol`, and give one sentence naming the mechanism cue for
the class. If the input does not support a field, use null.

## 7. Procedure for the study
1. Two raters label the stratified sample independently, **blind** to each other and to model labels.
2. `python scripts/agreement.py corpus/pilot_corpus.jsonl labels/<rater>_labels.jsonl` per pair; report
   Cohen's kappa per field with the number of items.
3. Adjudicate disagreements in a short meeting; record the decision and update this guide when a rule changes.
4. Write adjudicated rows to `labels/gold_labels.jsonl` (same row format).

Pilot note: the 80-record review sample in `reviewer_b_labels.jsonl` was labelled by an AI reviewer who could
see the rule labels, so its agreement figures are an upper bound and it is **not** gold.
