---
name: severity-triage-cbss
user-invocable: false
description: >
  Rate a confirmed compartment-boundary finding with the Compartment Breach Severity Score (CBSS v0.2): pick
  outcome level and fan-out, apply the CD/CX/AP reductions and the threat-model gate (TM=E -> Advisory), add
  CAT, ARC and, for TEEs, FORM and RCH; apply structural rules R1-R5. Then map the result to CVSS v4.0, SSVC
  and CWE for external reporting, use KEV and EPSS only for prioritising published CVEs, and cross-check with
  vendor guides such as the Chromium severity guidelines. Includes worked examples and the pitfalls that
  most often produce wrong tiers (out-of-model attacks under R5, vendor-not-excluded outcomes, double counting).
  Use it for every confirmed finding and every public advisory you ingest. Do NOT use it to decide whether
  something is a bug at all (use the evidence gate in redteam-evidence-gate), to label the class from scratch
  (use taxonomy-labelling-method or compartment-attack-surface), or to plan disclosure (use
  disclosure-patch-review).
---

# Severity triage with CBSS v0.2

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `severity-triage-cbss.internal.md` from it.

## 1. Scope and mental model

- **CBSS is promise-relative.** It asks how much of the boundary's promise broke and for how many
  compartments, not how bad the bug is in general. Definitions live in
  `compartment/taxonomy/compartment_model.yaml` (`cbss:` block); the reference implementation is
  `compartment/scripts/cbss.py`.
- **Two steps.**
  1. Base level from outcome level `OL` (C control, A asset breach, P partial, V availability) and fan-out `F`
     (F1 one compartment, F2 a group, F3 every compartment on the host or device, F4 fleet or relying
     parties):

     | OL \ F | F1 | F2 | F3 | F4 |
     |---|---|---|---|---|
     | C | 4 | 4 | 5 | 5 |
     | A | 3 | 4 | 4 | 5 |
     | P | 2 | 2 | 3 | 3 |
     | V | 1 | 1 | 2 | 2 |

  2. `level = base - min(CD,2) - [CX>=1] - [AP in {X,U}]`, floor 1. `TM=E` gives **Advisory** (no tier).
     Tiers: 5 Critical, 4 High, 3 Medium, 2 Low, 1 Informational.
- **Supplemental fields** `BR` (I/F/P/H breadth), `PS` (persistence), `DT` (detectability) and the gap flag
  `TM=G` order findings inside a tier; they never change it.
- **Vector**: `CBSS:0.2/CAT/ARC/CLS/CH/OL/F/DIR/CD/CX/AP/TM/BR/PS/DT[/FORM/RCH when CAT=tee]`. Always report
  the vector with the tier, never the tier alone.
- **Structural rules that change fields**: R1 (E-classes only where the attacker controls the environment),
  R2 (confused-deputy impact = authority gap; in a TEE set by `reach`), R3 (no internal separation: one bug
  compromises the whole compartment), R4 (per-application boundaries hypothesised to carry more defects;
  informs hunting, not scoring), R5 (`TM` comes from the specific implementation's published model, not the
  category).

## 2. Where it applies (by compartment category)

| Category | Baseline attacker (`AP:B`) | Typical F | Where `TM` comes from | Public reference |
|---|---|---|---|---|
| process | code running in the container, renderer or agent sandbox | F3 for host kernel or shared runtime escapes; F2 for one tenant | runtime and kernel docs; for Chromium, the compromised-renderer model | Chromium compromised-renderer doc [10]; Chromium severity [9] |
| vm | guest kernel (or guest user for IN findings against its own kernel) | F3 for hypervisor/host; F1 for guest-internal IN | project security policy and supported configurations | Xen policy refers to SUPPORT.md [16]; QEMU security doc [15] |
| tee (all forms) | the resource manager: host OS, hypervisor, normal world | DIR=IN usually F1; DIR=OUT/DEP follows `reach` (normal-world F3, host-process F1, shared-only/mailbox-only F1 and often an oracle); attestation forgery F4 | the specific implementation's model (R5): untrusted set, memory protection, side-channel scope | Linux CoCo model (host DoS out of scope) [11]; Intel memory protection [12] |
| language | the untrusted module, script or program | F2 when one runtime process serves many modules; F3 when the escape reaches the host | runtime security docs | Wasmtime security [13]; V8 sandbox [14] |
| intra | the peer compartment in the same address space | F1-F2 | the compartment framework's stated model | - |

## 3. Hunt checklist (triage procedure)

### 3.1 Fill the fields

1. **Confirm evidence first.** CBSS scores what you demonstrated, plus what the vendor *states*. Phrases like
   "cannot be ruled out" go to `ol_possible` with `ol_basis: vendor-not-excluded`; use them as `OL` only when
   nothing else is stated (labelling guide, section 3).
2. **CAT, ARC, DIR** from the boundary (archetype C/S/I; legacy `ARC:D` reads as `ARC:S` with
   `RCH:normal-world`, `FORM:secure-world`).
3. **CLS and CH** name the *mechanism* (class codes G1-S3 from the YAML), never the outcome.
4. **OL** is the highest outcome demonstrated or vendor-stated, at the target compartment or its monitor.
5. **F** counts compartments whose guarantee is void. For TEE OUT/DEP findings apply the `reach_rule`.
   Attestation forgery or a key that lets anyone impersonate a platform is F4 (relying parties).
6. **CD** counts independent containment layers still standing in the deployment you score (jailer,
   seccomp, stub domain, SELinux, process sandbox around a device model); count only layers that exist.
7. **CX** is 1 if another undisclosed bug is needed. A public, unfixed bug is not "undisclosed".
8. **AP**: B baseline; X extra foothold (privileged host user, compromised device model); U victim or
   operator action (pull a malicious image, `docker exec` into an attacker container).
9. **TM**: I in model; G model silent (this is a model-gap finding, report it as such); E explicitly
   excluded -> Advisory. Look up the *implementation* model (R5).
10. **BR, PS, DT** for ordering.

### 3.2 Compute and record

11. `python compartment/scripts/ckb.py score --arc C --cls A1 --ch O --ol C --f 3 --dir DEP --ap U --br F --ps P`
    (MCP `compartment_score`). Add `--cat` always, and for TEEs `--form` and `--rch`
    (e.g. `--cat tee --form confidential-vm --rch shared-only`); the output is the full v0.2 vector.
    In Python, `cbss.Finding(..., cat="tee", form="confidential-vm", rch="shared-only")` does the same.
12. Record: vector, base, level, tier, `ol_basis`, the evidence quote (at most 25 words, per the KB rules),
    and the TM source URL.

### 3.3 Worked examples (full reasoning in `references/worked-examples.md`)

| Finding | Vector (abridged) | Base -> level | Tier |
|---|---|---|---|
| runc CVE-2019-5736: container overwrites host runc via fd mishandling around /proc/self/exe; needs an attacker image or `docker exec` [5] | `CAT:process/ARC:C/CLS:A1+G2/CH:O/OL:C/F:3/DIR:DEP/AP:U/BR:F/PS:P` | 5 -> 4 | High |
| VENOM CVE-2015-3456 as stated outcome (guest DoS) [6] | `CAT:vm/ARC:C/CLS:G1/OL:V/F:1/DIR:OUT` | 1 -> 1 | Informational |
| VENOM scored on the not-excluded code-execution outcome, QEMU confined by one sandbox layer [6] | `CAT:vm/ARC:C/CLS:G1/OL:C/F:1/DIR:OUT/CD:1` + `ol_basis: vendor-not-excluded` | 4 -> 3 | Medium |
| XSA-479: Xen skips an IBPB so a guest kernel cannot isolate its own tasks [7] | `CAT:vm/ARC:C/CLS:S1/CH:S/OL:P/F:1/DIR:IN` | 2 -> 2 | Low |
| Boomerang: TA writes normal-world kernel memory for an untrusted app [8] | `CAT:tee/ARC:S/CLS:A1+P3/OL:C/F:3/DIR:DEP/FORM:secure-world/RCH:normal-world` | 5 -> 5 | Critical |
| Host starves a confidential VM (Linux CoCo model: host DoS out of scope) [11] | `CAT:tee/ARC:S/CLS:S3/CH:E/OL:V/F:1/DIR:IN/TM:E/FORM:confidential-vm/RCH:shared-only` | 1 -> - | Advisory |
| Battering RAM replays SEV-SNP launch measurement; vendors treat physical DRAM attacks as out of scope [17] | `CAT:tee/ARC:S/CLS:L1+O2/CH:S/OL:A/F:4/DIR:IN/AP:X/TM:E/BR:H` | 5 -> - | Advisory |
| incus GHSA-92jx-73cc-wf5v: clients of one project receive S3 keys of default-project buckets (vendor: Moderate, CVSS 3.1 6.5) [18] | `CAT:process/ARC:C/CLS:A4/CH:G/OL:A/F:2/DIR:LAT` | 4 -> 4 | High |

The last row shows a real divergence: CVSS scores the vulnerable API; CBSS scores the project boundary
whose promise broke for a group of tenants.

### 3.4 Map for external reporting

13. **CVSS v4.0** [1]. Score the *vulnerable system* (the component with the bug) and put impacts outside it
    in the *subsequent system* metrics (SC/SI/SA), which replace v3 Scope [1].

    | CBSS | CVSS v4.0 |
    |---|---|
    | OL at the vulnerable component | VC/VI/VA |
    | F >= 2 or an escape to host/monitor | SC/SI/SA non-None |
    | a race must be won (O1, E1) | AT:P (race conditions are listed under Attack Requirements) [1] |
    | AP:U | UI:P or UI:A per the user-interaction definitions [1] |
    | AP:X | PR:H if it is a privilege, otherwise AT:P |
    | CD (deployment layers) | Environmental modified metrics (mitigations in the consumer's environment) [1] |
    | CX, TM, BR, DT | no equivalent; state them in text; CVSS supplemental metrics never change the score [1] |

    Label the number with its nomenclature (CVSS-B, CVSS-BT, CVSS-BE, CVSS-BTE) and always give the vector [1].
14. **SSVC** [2]. NVD records can carry CISA-coordinator SSVC data with `exploitation`, `automatable` and
    `technicalImpact` decision points [19]; CBSS `OL:C` corresponds to technical impact "total", other levels
    to "partial" (judgement, record it).
15. **CWE** from the class (CWE-1000 research view [20]): G1 -> CWE-20; G2 -> CWE-822; O1 -> CWE-367;
    A1 -> CWE-441; O3/L4 -> CWE-226; O2 on SoC fabrics -> CWE-1189; S1 -> CWE-1303 or CWE-1342 (see
    trust-boundary-interface-audit for the table and links).

### 3.5 Prioritise (published CVEs only)

16. **KEV** [3]: CISA's catalogue of vulnerabilities exploited in the wild, available as CSV and JSON, meant
    as an input to prioritisation. A KEV-listed boundary bug jumps the queue inside its tier.
17. **EPSS** [4]: daily probability that a published CVE is exploited in the next 30 days, with percentiles,
    via CSV and API. Use it to order within a tier; it says nothing about severity and does not exist for
    unpublished findings. `ingest.py kev-epss` and `harvest.py kev|epss` cache both feeds in the KB.
18. **Order**: CBSS tier, then KEV, then EPSS, then `BR` (H > P > F > I), `PS:P`, `TM:G` (cbss.py sort key).

### 3.6 Vendor guides

19. **Chromium** [9]: Critical (S0) includes chains from web content to code execution outside the sandbox;
    renderer sandbox escapes are typically High (S1) because they need a compromised renderer; most crashes
    are not vulnerabilities; MiraclePtr-protected use-after-free is not a security bug; V8 heap-sandbox
    bypasses with out-of-sandbox write are Medium. CBSS treats the compromised renderer as the baseline
    attacker of the renderer boundary (`AP:B`), so CBSS can be one tier above Chromium for a sandbox escape:
    report Chromium's rating to Chromium and keep CBSS for cross-category comparison.
20. **Linux kernel** [21]: the security team asks for verifiable impact statements and warns that
    AI-generated reports often invent theoretical consequences; state demonstrated outcome only.
21. **Xen** [16]: the project decides impact and affected configurations during the advisory process; align
    your `CD` and configuration assumptions with the advisory text.

## 4. Tools and harnesses

| Tool | Link | Good for | Licence (if stated) |
|---|---|---|---|
| `cbss.py` / `ckb.py score` / MCP `compartment_score` | sandbox-vuln-kb compartment module | vectors, levels, tiers, sort order | KB |
| `ckb.py search --type record` | sandbox-vuln-kb | two closest public analogues to cite next to the score | KB |
| FIRST CVSS v4.0 specification | [1] | external CVSS vector | FIRST terms (attribution required) [1] |
| SSVC | [2] | stakeholder decision trees | see site |
| KEV catalogue | [3] | exploited-in-the-wild signal | see site |
| EPSS | [4] | 30-day exploitation probability | see site |
| NVD CVE API 2.0 | [19] | CVSS, CWE, KEV and SSVC fields per CVE | public API |

## 5. Severity notes (pitfalls)

- **Out-of-model (R5).** The same physical attack can be in model for one implementation and excluded for
  another. Intel documents different memory protection for client SGX (encryption, integrity, freshness)
  and for TDX/scalable platforms (no physical anti-replay) [12]; BadRAM found alias checking already present
  on TDX and scalable SGX but not on SEV-SNP [22]. Score per implementation and platform variant.
- **Vendor-not-excluded.** Never silently upgrade `OL` to the worst case the vendor did not exclude; carry
  `ol_basis` and, if useful, two vectors (stated and not-excluded) as in the VENOM rows.
- **Mechanism, not outcome.** A crash from a parse error is G1 with `OL:V`, not S3.
- **E-class in Contain targets** violates R1 unless the model includes a malicious backend or driver domain.
- **Double counting.** A precondition is either `AP:X/U` or `CX:1`, not both, unless both are true.
- **Fan-out from reach.** A TEE deputy bug's fan-out is set by `reach`, not by the number of TAs (R2).
- **Legacy vectors.** Corpus rows labelled before v0.2 may show `CBSS:0.1` and `ARC:D`; rescore before
  comparing.
- **Advisory is not "ignore".** `TM:E` findings still go to the vendor and to the report as model notes.

## 6. Public case studies

1. runc CVE-2019-5736 [5]. 2. VENOM CVE-2015-3456 [6]. 3. XSA-479 [7]. 4. Boomerang [8].
5. Linux CoCo DoS exclusion [11]. 6. Battering RAM and vendor scope [17]. 7. incus GHSA-92jx-73cc-wf5v [18].
8. Chromium severity examples (renderer escapes, V8 sandbox, MiraclePtr) [9].

## 7. Hand-offs

- Unsure the finding is real or reproducible -> **redteam-evidence-gate**.
- Class or direction disputed -> **taxonomy-labelling-method** (reviewer pass) or **compartment-attack-surface**.
- After scoring -> **variant-analysis** (score each variant separately) and **disclosure-patch-review**.
- Physical/substrate scope questions -> **hardware-side-channel-fault**; attestation forgery fan-out ->
  **firmware-boot-attestation-chain**; TEE implementation models -> **tee-security**.
- Tournament or panel review of disputed tiers -> **redteam-tournament**, **redteam-adversarial-review**.

## 8. Sources

1. CVSS v4.0 specification: https://www.first.org/cvss/v4.0/specification-document
2. SSVC: https://certcc.github.io/SSVC/
3. CISA KEV catalogue: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
4. EPSS: https://www.first.org/epss/
5. NVD CVE-2019-5736: https://nvd.nist.gov/vuln/detail/CVE-2019-5736
6. NVD CVE-2015-3456: https://nvd.nist.gov/vuln/detail/CVE-2015-3456
7. Xen XSA-479: https://xenbits.xen.org/xsa/advisory-479.html
8. Boomerang (NDSS 2017): https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/boomerang-exploiting-semantic-gap-trusted-execution-environments/
9. Chromium severity guidelines: https://chromium.googlesource.com/chromium/src/+/main/docs/security/severity-guidelines.md
10. Chromium compromised renderers: https://chromium.googlesource.com/chromium/src/+/main/docs/security/compromised-renderers.md
11. Linux CoCo (SNP/TDX) threat model: https://docs.kernel.org/security/snp-tdx-threat-model.html
12. Intel SoC memory protection: https://cdrdv2-public.intel.com/869103/2026%20WW23%20SoC%20Memory%20Protection%20869103-0011.pdf
13. Wasmtime security: https://docs.wasmtime.dev/security.html
14. V8 sandbox: https://v8.dev/blog/sandbox
15. QEMU security documentation: https://www.qemu.org/docs/master/system/security.html
16. Xen security policy: https://xenproject.org/developers/security-policy/
17. Battering RAM: https://batteringram.eu/
18. incus GHSA-92jx-73cc-wf5v: https://github.com/lxc/incus/security/advisories/GHSA-92jx-73cc-wf5v
19. NVD CVE API 2.0: https://nvd.nist.gov/developers/vulnerabilities
20. CWE-1000 research view: https://cwe.mitre.org/data/definitions/1000.html
21. Linux kernel security bugs: https://docs.kernel.org/process/security-bugs.html
22. BadRAM: https://badram.eu/
