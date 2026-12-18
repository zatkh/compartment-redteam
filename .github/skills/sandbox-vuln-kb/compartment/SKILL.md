---
name: compartment-attack-surface
description: >
  Classify, score and hunt vulnerabilities at compartment boundaries in five categories: process/container
  sandboxes, VMs/microVMs/unikernels, TEEs (one category: enclaves, secure worlds, confidential VMs/realms,
  coprocessor and accelerator TEEs as forms with their own security models), language runtimes, and
  in-address-space compartments; AI-agent sandboxes are a domain on top. Uses the compartment model v0.2:
  3 archetypes, TEE facets (form, isolation root, reach, untrusted set, memory protection, attestation),
  33 classes in 8 families, and the Compartment Breach Severity Score (CBSS v0.2). Use it to label a finding or advisory, give it a compartment-relative severity,
  retrieve analogous public bugs and class definitions, decide which classes to hunt in a new target, and add
  reviewed labels to the public corpus.
---

# Compartment attack surface (sub-skill of sandbox-vuln-kb)

**Idea in one line.** Every boundary bug is an unendorsed integrity flow, an undeclassified secrecy flow or an
unauthorised use of authority, entering through a gate, a shared object, the environment, the substrate or a
lifecycle step, or a change to the policy that defines those terms. What changes between sandbox types is
*who controls whose environment* (the archetype) and therefore which classes are reachable.

Always loaded (about 3k tokens): `taxonomy/compartment_model.yaml`. Retrieve everything else.

## Ground rules
1. Labels come only from `taxonomy/compartment_model.yaml`. If nothing fits, say so and propose a class in
   the PR; do not invent codes.
2. Use only what the source states. Quote at most 25 words as evidence. When the vendor says an outcome
   "cannot be ruled out", record it as `ol_basis: vendor-not-excluded`, not as a demonstrated outcome.
3. Every corpus record links a public source. Internal findings, hunts and private platform details go to the
   private overlay (`SVKB_PRIVATE_DIR`), never to `corpus/` or any training export.
4. Rule labels are **silver**. They seed review; they are never final training data or paper statistics.

## Label a finding (answer in order)
1. **Category and archetype** of the boundary. Category: process, vm, tee, language or intra. Archetype: who is
   more privileged, and does the attacker control part of the victim's environment? Contain (C) host
   privileged, attacker inside; Shield (S) the attacker manages the protected compartment's resources, which
   is the defining relation of **every TEE form** (SGX/Keystone/VBS enclaves, TrustZone TAs and the secure
   world, VTL1 trustlets, TDX/SNP/CCA confidential VMs, SEP/GPU TEEs); Intra (I) same address space (MPK,
   CHERI, SFI, library sandboxing). For a TEE also record its **form** and **reach** (host-process,
   normal-world, shared-only, mailbox-only) from `tee.implementations`; reach sets the default fan-out when
   the TEE side acts against its host (normal-world → F3, as in Boomerang). Threat-model membership (TM)
   comes from that implementation's own published security model (rule R5), not from the TEE category.
   (v0.1's "Dual" archetype is retired; `--arc D` is read as S + secure-world + normal-world reach.)
2. **Direction**: OUT (contained side → host or monitor), IN (host/untrusted world → protected compartment,
   also guest user → guest kernel), LAT (peer compartments or clients of a shared service), DEP (through a
   more privileged deputy acting for the attacker).
3. **Class** (primary + up to three secondary). Decision aids:
   - Input at a declared interface with the wrong shape, reference, order, reply or caller → **G1–G5**.
   - Memory, file or handle both sides can touch (double fetch, ownership, residue, uncontrolled channel) → **O1–O4**.
   - Attacker controls the victim's interrupts, scheduling, paging or environment values → **E1–E4**
     (rule R1: only Shield, i.e. any TEE form, or a malicious backend/driver domain).
   - A more privileged component acts on the attacker's behalf (symlink/mount/fd, image config, agent tool
     call) → **A1**; over-privilege, inheritance or cross-client movement → **A2–A4**.
   - Mediation incomplete, policy state changed, misconfigured or the enforcement TCB itself broken
     (hypervisor, firmware, JIT compiler of an SFI runtime) → **P1–P5**.
   - Creation, attestation, snapshot/restore, sealing/rollback or teardown → **L1–L4**.
   - Shared hardware and budgets (speculation, covert channels, exhaustion) → **S1–S3**; faults injected
     through the substrate (voltage/clock glitching, Rowhammer, bus tampering) → **S4**, with the effect
     (P5, I1) as a secondary class.
4. **Outcome** C control / A asset breach / P partial / V availability, and **fan-out** F1 one compartment,
   F2 a group, F3 every compartment on the host or device, F4 fleet or relying parties.
5. **Modifiers**: containment layers still standing (CD), extra bugs needed (CX), attacker position (B baseline,
   X extra foothold, U victim action), threat model (I in, G silent, E excluded → Advisory).
6. Score: `python scripts/ckb.py score --arc C --cls G1 --ch G --ol C --f 3 --dir OUT --cd 1` →
   vector + tier. Report the vector string with the tier, never the tier alone.

The full decision guide with worked edge cases is `labels/labelling_guide.md`.

## Commands
```bash
python scripts/ckb.py search "virtio descriptor length guest" --type record   # analogous public bugs
python scripts/ckb.py search "double fetch shared memory" --type class        # class definitions
python scripts/ckb.py classify --family vm-microvm-vmm --title "..." --impact "..."   # silver pre-label
python scripts/ckb.py score --arc S --cls E2 --ch E --ol C --f 1 --dir IN --tm G --cat tee --form confidential-vm --rch shared-only
python scripts/ckb.py show XSA-449                                            # one corpus record
python scripts/ckb.py matrix                                                  # class-family shares per group
```
MCP: `compartment_search`, `compartment_classify`, `compartment_score`, `compartment_show` (see `../scripts/mcp_server.py`).

## Use in the red-team loop
- **Triage**: label each new finding, score it, and attach the two closest public analogues (`search --type record`).
- **Plan hunts**: for a target, take its archetype and family, read the family's row in `ckb.py matrix`,
  and hunt the dominant classes first. Then hunt the *under-represented* classes the archetype allows
  (for a Shield target, E1–E4 and L1 even if its own advisories show none): low counts in public data
  usually mean unexamined, not absent.
- **Variant analysis across families**: a confirmed class in one family becomes a hypothesis in every family
  whose archetype allows it (`search --cls <code>` lists instances; `../scripts/kbq.py variants` lists products).
- **Review findings from other agents**: check that the class matches the mechanism (not the outcome), the
  direction matches the archetype, and E-classes only appear where the attacker controls the environment.

## Contribute labels
1. `python scripts/harvest.py all` (network needed), then `python scripts/build_corpus.py`.
2. `python scripts/llm_label.py --models <a,b,c> --select low-confidence` → per-model labels and a jury file;
   records without a majority go to humans.
3. Two people label the stratified review sample independently, blind to each other and to the model labels;
   `python scripts/agreement.py` reports Cohen's kappa per field; adjudicate disagreements.
4. Adjudicated labels become **gold** (`labels/gold_labels.jsonl`); only gold feeds fine-tuning and paper numbers.
5. `python scripts/export.py` regenerates retrieval chunks, the graph, SFT/RAFT files and the eval set.
