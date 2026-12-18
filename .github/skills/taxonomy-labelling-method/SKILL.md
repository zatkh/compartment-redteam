---
name: taxonomy-labelling-method
user-invocable: false
description: >
  How the compartment taxonomy (categories, archetypes, classes, CBSS fields) is built, labelled and kept
  valid: grounding in Landwehr et al. (1994), the Nickerson et al. taxonomy-development method, the NIST Bugs
  Framework, the CWE-1000 hierarchy and CAPEC; measuring inter-rater agreement (Cohen's and Fleiss' kappa,
  Landis and Koch bands) and running a blind reviewer pass with the KB's agreement tooling; proposing a new
  class; and deprecating values with aliases, using the TEE merge (TEE is one category with form and
  implementation facets) as the worked example. Use it when labels disagree, when a finding fits no class,
  when preparing gold labels or paper statistics, or before changing the taxonomy. Do NOT use it to label a
  single routine finding (use compartment-attack-surface), to score severity (use severity-triage-cbss) or to
  hunt (use trust-boundary-interface-audit).
---

# Taxonomy and labelling method

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `taxonomy-labelling-method.internal.md` from it.

## 1. Scope and mental model

- **Objects of the taxonomy**: boundary findings and advisories. **Dimensions** (each orthogonal to the
  others): category (`process`, `vm`, `tee`, `language`, `intra`), archetype (C/S/I), class (32 codes in 8
  families: G, O, E, A, P, I, L, S), channel, direction, phase, outcome and fan-out, plus TEE facets (`form`,
  `isolation_root`, `reach`, `untrusted`, `memory_protection`, `attestation`) and the `domain` tag
  (`ai-agent`, `browser`, ...). Source of truth: `compartment/taxonomy/compartment_model.yaml` (v0.2).
- **Design rule that keeps it valid**: a *category* changes when the mediator or the defining trust relation
  changes; a *facet* changes when the relation is the same and only security-model parameters differ. TEE
  forms all share the Shield relation (the resource manager is distrusted), so they are one category with
  facets; AI-agent sandboxes reuse an isolation mechanism, so they are a domain, not a category.
- **Class = mechanism, not outcome.** The labelling guide's confusion table exists because raters drift to
  outcome words ("DoS", "escape").
- **Prior art to align with.**
  - Landwehr et al. classify program security flaws by genesis, time of introduction and location, document
    50 flaws, and explicitly make no claim about the distribution of flaws [1]. Lesson: a taxonomy can be
    useful without claiming representative statistics; say the same about the pilot corpus.
  - Nickerson et al. give a method for taxonomy development in information systems [2]: a meta-characteristic
    and iterative empirical-to-conceptual and conceptual-to-empirical rounds until ending conditions hold.
    The ending-condition list used below (concise, robust, comprehensive, extendible, explanatory, and
    objective conditions such as "no new dimension in the last round") is quoted from memory of the paper
    [unverified].
  - The NIST Bugs Framework formalises weaknesses and vulnerabilities as chains of weaknesses with causation,
    propagation and composition rules, published as NIST SP 800-231 [3]. Use its chain idea for
    `cls_secondary` (amplifiers I2, A2 and entry bugs I1 chained to a boundary class).
  - CWE-1000 is the research view organising all weaknesses into pillars, classes, bases and variants, plus
    chains and composites; its own mapping status is PROHIBITED, so map findings to base or variant entries,
    never to the view [4].
  - CAPEC catalogues attack patterns [5]; use it for the *attacker technique* column when a report needs one,
    not as a substitute for the class.

## 2. Where it applies (by compartment category)

| Category | Hardest labelling decisions | Rule or guide row to apply | Example |
|---|---|---|---|
| process | A1 vs G2 vs P2 for paths, fds and mounts acted on by a runtime | privileged runtime as deputy -> A1 (+O1 race, +G2 provenance); attacker sets the policy root -> P2 | runc fd mishandling [6] |
| vm | OUT vs IN when the hypervisor's mistake hurts isolation *inside* a guest | guest user vs own guest kernel -> `ARC:C`, `DIR:IN`, F1 | XSA-479 [7] |
| tee | archetype always S; FORM and RCH mandatory; E-classes allowed (R1); legacy `ARC:D` | `archetype_aliases {D: S}`; fan-out of OUT/DEP from `reach_rule` | Boomerang [8] |
| language | compiler/JIT bug in the sandboxing runtime | JIT or compiler miscompilation in an SFI/Wasm runtime -> P5, not G1 | V8 sandbox scope [9] |
| intra | LAT with mutual distrust; capability provenance | G2 for forged or stale capabilities; O2 for shared-buffer re-permissioning | CHERI [10] |
| ai-agent domain | category of the mechanism (usually process); A1 for tool calls acting for injected content | `domain: ai-agent`, never a category | MCP security guidance [11] |

## 3. Hunt checklist (procedures)

### 3.1 Label consistently (single item)

1. Decide **boundary relevance** first (labelling guide section 0); non-boundary bugs get
   `boundary_relevant: false` and no class.
2. Fix **archetype and direction** before class (they constrain it).
3. Pick **one primary class** by mechanism, up to three secondary; cite at most 25 words of evidence and one
   sentence naming the mechanism cue.
4. Silver pre-label: `python compartment/scripts/ckb.py classify --family <f> --title "..." --impact "..."`;
   jury: `python compartment/scripts/llm_label.py --models <a,b,c> --select low-confidence` (records without a
   majority go to humans). Silver labels never become paper statistics or training data.

### 3.2 Run a reviewer pass (agreement study)

5. **Sample**: stratify by category, family and class family so rare cells (E, L, S) are present; include
   at least 10-15% items expected to be non-boundary to test relevance agreement.
6. **Blind**: raters see the source text only, not rule labels, model labels or each other's labels. The
   pilot's reviewer B saw rule labels, so its figures are an upper bound and not gold (pilot note in the
   labelling guide).
7. **Two raters** -> Cohen's kappa per field [12]: `python compartment/scripts/agreement.py
   corpus/pilot_corpus.jsonl labels/<rater>_labels.jsonl` (fields: class 32-way, class family, outcome level,
   fan-out, direction; relevance disagreements listed separately).
8. **Three or more raters, or an LLM jury** -> Fleiss' kappa, which generalises kappa to a fixed number of
   ratings per item where raters may differ between items [13]:

   ```python
   def fleiss_kappa(table):  # table[i][j] = raters assigning item i to category j; equal row sums n
       N, n = len(table), sum(table[0]); k = len(table[0])
       p = [sum(r[j] for r in table) / (N * n) for j in range(k)]
       P = [(sum(c * c for c in r) - n) / (n * (n - 1)) for r in table]
       Pbar, Pe = sum(P) / N, sum(x * x for x in p)
       return (Pbar - Pe) / (1 - Pe)
   ```

9. **Report** kappa with n, raw agreement and the Landis and Koch band (poor, slight, fair, moderate,
   substantial, almost perfect) [14]; `agreement.py` prints these bands.
10. **Read the confusion list, not only kappa.** Pilot (80 items, 79 both relevant): class 32-way kappa
    0.513 (n=77), class family 0.563, outcome level 0.722, fan-out 0.387, direction 0.503; top confusions
    O2->G1, A1->S3, G1->G5, A1->P2 (`compartment/reports/agreement.md`). Each frequent confusion becomes a
    decision row in `labels/labelling_guide.md`.
11. **Adjudicate** in a short session, record the decision and the rule it implies, write adjudicated rows
    to `labels/gold_labels.jsonl`. Only gold feeds fine-tuning and paper numbers.
12. **Targets** (project policy, not a standard): do not publish class-level statistics below "moderate"
    class-family agreement; fan-out below "moderate" means the F definitions need examples, not more raters.

### 3.3 Add a class

13. **Evidence**: at least three public instances from different families that no existing class plus
    facet can describe without losing the mechanism.
14. **Orthogonality test**: write the new class's violation (V1-V5), channel and violated assumption; if
    all three equal an existing class, it is a sub-case (use a facet or `cls_secondary`), not a class.
15. **Distinguishability test**: two raters label 20 items containing the candidate and its nearest
    neighbours; if they cannot separate them (kappa below moderate on that subset), refine the definition.
16. **Change set** (one PR): YAML `classes:` entry (code, family, name, violation, channel,
    thesis_property, assumption, public_instance with source); `prelabel.py` rules; a decision row in
    `labelling_guide.md`; regenerate exports (`export.py`), corpus (`build_corpus.py`), statistics
    (`stats.py`); run `tests_compartment.py`; bump `version` and add a `changes_from_*` note.
17. **Ending check** in the spirit of Nickerson et al. [2]: did the round add a class or dimension? If yes,
    run another round on fresh items before declaring the taxonomy stable.
18. **Worked example, S4 (substrate fault injection, v0.2).** Evidence from three families: Plundervolt
    (SGX enclave), CLKSCREW (TrustZone secure world), One Glitch (AMD security processor), plus Rowhammer
    for DRAM. Orthogonality: violation V2 through channel S, unlike S1 (V1) and S3 (V5). Change set: YAML
    entry, a `prelabel.py` rule, a decision row in `labelling_guide.md`, rebuilt corpus and exports, test
    count 32 -> 33. Still to do: the distinguishability test (step 15) against S1 and P5 with two raters.

### 3.4 Deprecate and alias (worked example: the TEE merge, v0.1 -> v0.2)

18. **Problem**: v0.1 split TEEs across a Shield archetype (enclave, enclave SDK, CVM, paravisor, attestation,
    VBS enclave families) and a separate "Dual" archetype used only for TrustZone; the main KB had separate
    `vbs-enclave`, `confidential-vm` and `physical-attestation` layers.
19. **Analysis**: all forms share the defining relation (the protected compartment distrusts the software
    that manages its resources), consistent with the Confidential Computing Consortium's TEE definition and
    the hardware-TEE SoK [15][16]. What differed (granularity, isolation root, outward reach, untrusted set,
    memory protection, attestation) are security-model parameters, so they became facets; the thesis
    behind the model also speaks of various forms of TEEs with their own threat and security models.
20. **Change**: one `tee` category with `forms` (enclave, secure-world, confidential-vm, coprocessor,
    accelerator), `facets` and 13 `implementations` with sources; "Dual" removed, its content kept as the
    `reach` facet (`normal-world`); new rule R5 (TM comes from the implementation's published model).
21. **Aliases so nothing breaks**: `archetype_aliases {D: S}`; `family_aliases` map v0.1 names
    (`sgx-enclave` -> `tee-enclave`, `trustzone-tee` -> `tee-secure-world`, `confidential-vm` -> `tee-cvm`,
    ...); `cbss.py` reads `ARC:D` as `ARC:S` with `RCH:normal-world` and `FORM:secure-world`; the main KB
    gained `tee_form`, `tee_impl` and `deprecated_aliases`, and `normalize_tags()` rewrites deprecated values
    while recording them in `_deprecated`; `validate.py` warns on deprecated values and on TEE records without
    `tee_form`.
22. **Migration discipline**: back up, migrate records with a script, re-run validation, re-run
    `build_corpus.py` and `stats.py` so every statistic is regenerated under the new grouping, and keep the
    aliases for at least one release before removing them. Old corpus rows may still show `CBSS:0.1`
    vectors until rebuilt; say so wherever numbers are quoted.

## 4. Tools and harnesses

| Tool | Link | Good for | Licence (if stated) |
|---|---|---|---|
| `agreement.py` | sandbox-vuln-kb compartment module | Cohen's kappa per field, bands, confusions | KB |
| `llm_label.py` | sandbox-vuln-kb compartment module | multi-model jury labels for low-confidence items | KB |
| `prelabel.py` / `ckb.py classify` | sandbox-vuln-kb compartment module | rule-based silver labels | KB |
| `validate.py`, `kbq.py vocab` | sandbox-vuln-kb | controlled vocabulary, deprecated-value warnings | KB |
| NIST Bugs Framework | [3] | formal weakness chains for secondary classes | NIST |
| CWE-1000 | [4] | mapping classes to base/variant CWEs | MITRE terms |
| CAPEC | [5] | attack-pattern references | MITRE terms |

## 5. Severity notes

- Label errors propagate into CBSS: archetype sets which classes are legal, direction sets fan-out
  defaults, TEE `reach` sets DEP fan-out. Re-score every item whose class, direction or reach changes at
  adjudication.
- Fan-out had the lowest pilot agreement (0.387); treat CBSS tiers from silver labels as provisional.
- When an alias changes a family's category (for example v0.1 `trustzone-tee` to `tee-secure-world`), the
  per-category statistics change; re-run `stats.py` before quoting numbers.

## 6. Public case studies

1. Landwehr et al.: three-dimension flaw taxonomy with 50 documented flaws and an explicit
   non-representativeness caveat [1].
2. Nickerson et al.: a general taxonomy-development method for IS research [2].
3. NIST Bugs Framework and SP 800-231 [3].
4. CWE-1000 research view and its mapping prohibition [4].
5. Cohen 1960, Fleiss 1971, Landis and Koch 1977 as the agreement statistics used [12][13][14].
6. The v0.2 TEE merge in this pack's own taxonomy (section 3.4), grounded in [15][16].

## 7. Hand-offs

- Routine labelling and corpus commands -> **compartment-attack-surface**, **sandbox-vuln-kb**.
- Score after adjudication -> **severity-triage-cbss**.
- Category-specific labelling questions -> **tee-security**, **vm-hypervisor-security**,
  **process-container-sandbox-security**, **language-runtime-sandbox-security**,
  **intra-process-compartment-security**, **ai-agent-sandbox-security**.
- Independent review of a taxonomy change -> **redteam-adversarial-review**; evaluation of a labelling model
  -> **redteam-eval**.

## 8. Sources

1. Landwehr et al., A taxonomy of computer program security flaws (ACM CSUR 1994): https://dl.acm.org/doi/10.1145/185403.185412
2. Nickerson, Varshney, Muntermann, A method for taxonomy development (EJIS 2013): https://link.springer.com/article/10.1057/ejis.2012.26
3. NIST Bugs Framework: https://www.nist.gov/itl/csd/secure-systems-and-applications/samate/bugs-framework-bf
4. CWE-1000 research view: https://cwe.mitre.org/data/definitions/1000.html
5. CAPEC: https://capec.mitre.org/
6. NVD CVE-2019-5736 (runc): https://nvd.nist.gov/vuln/detail/CVE-2019-5736
7. Xen XSA-479: https://xenbits.xen.org/xsa/advisory-479.html
8. Boomerang (NDSS 2017): https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/boomerang-exploiting-semantic-gap-trusted-execution-environments/
9. V8 sandbox: https://v8.dev/blog/sandbox
10. CHERI: https://www.cl.cam.ac.uk/research/security/ctsrd/cheri/
11. MCP security best practices: https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices
12. Cohen, A coefficient of agreement for nominal scales (1960): https://doi.org/10.1177/001316446002000104
13. Fleiss, Measuring nominal scale agreement among many raters (1971): https://doi.org/10.1037/h0031619
14. Landis and Koch, The measurement of observer agreement for categorical data (1977): https://doi.org/10.2307/2529310
15. CCC, A Technical Analysis of Confidential Computing: https://confidentialcomputing.io/wp-content/uploads/sites/10/2023/03/CCC-A-Technical-Analysis-of-Confidential-Computing-v1.3_unlocked.pdf
16. SoK: Hardware-supported Trusted Execution Environments: https://arxiv.org/abs/2205.12742
