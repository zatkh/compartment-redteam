# CBSS v0.2 worked examples (full reasoning)

Computed with `compartment/scripts/cbss.py` (`Finding(...).vector()`, `.level()`, `.tier()`). Every factual
statement about a bug cites the public source in the numbered list at the end. Field choices that are
judgement calls are marked "judgement".

## 1. runc CVE-2019-5736 (process, Contain, deputy)

- Facts: runc through 1.0-rc6 lets attackers overwrite the host runc binary and so obtain host root, by
  running a command as root in a container started from an attacker-controlled image or in an existing
  container attached with `docker exec`; the cause is file-descriptor mishandling related to
  `/proc/self/exe` [1].
- Fields: `CAT:process`, `ARC:C`. The privileged runtime acts on an object the container controls, so
  `CLS:A1` (confused deputy) with secondary `G2` (handle provenance); `CH:O` (a file object). `DIR:DEP`.
  `OL:C` (host root). `F:3` (every container on the host). `AP:U` because an operator must run the attacker
  image or `exec` into the container. `BR:F` (runtime), `PS:P` (the host binary stays overwritten).
- Vector: `CBSS:0.2/CAT:process/ARC:C/CLS:A1+G2/CH:O/OL:C/F:3/DIR:DEP/CD:0/CX:0/AP:U/TM:I/BR:F/PS:P/DT:N`
- Base 5, level 4, **High**. With an LSM layer that the deployment really enforces against this write,
  `CD:1` gives level 3 (judgement: only if the layer blocks this specific write).

## 2. VENOM CVE-2015-3456 (vm, Contain) - two vectors

- Facts: the NVD record for CVE-2015-3456 describes a QEMU floppy disk controller flaw reachable by guest
  users, with denial of service and possible arbitrary code execution [2].
- Stated outcome: `CBSS:0.2/CAT:vm/ARC:C/CLS:G1/CH:G/OL:V/F:1/DIR:OUT/CD:0/CX:0/AP:B/TM:I/BR:P/PS:T/DT:N`
  -> base 1, **Informational**.
- Not-excluded outcome (`ol_basis: vendor-not-excluded`), device model confined by one sandbox layer
  (judgement, deployment-specific): `.../OL:C/F:1/.../CD:1/...` -> base 4, level 3, **Medium**.
- Lesson: report both; never present the second as demonstrated.

## 3. Xen XSA-479 (vm, Contain, direction IN)

- Facts: Xen skips an IBPB when a vCPU returns to the CPU it last ran on; this is safe for isolation between
  vCPUs but stops the guest kernel isolating its own tasks, so guest processes may obtain information private
  to other entities in the guest; versions with XSA-254 fixes backported are affected; x86 only [3].
- Fields: `CLS:S1` (microarchitectural leakage), `CH:S`, `OL:P`, `F:1`, `DIR:IN` (the hypervisor's mistake
  harms isolation inside one guest; labelling guide row "guest user attacks its own guest kernel"),
  `BR:P`.
- Vector: `CBSS:0.2/CAT:vm/ARC:C/CLS:S1/CH:S/OL:P/F:1/DIR:IN/CD:0/CX:0/AP:B/TM:I/BR:P/PS:T/DT:N` -> **Low**.

## 4. Boomerang (tee, secure world, normal-world reach)

- Facts: TEE code has unrestricted access to untrusted-OS memory but little visibility into its protection
  semantics; Boomerang bugs let untrusted user-level apps read and write any normal-world memory, including
  kernel memory, through the TEE; confirmed on four TEE platforms, with full Android compromise shown in at
  least two cases [4].
- Fields: `CAT:tee`, `ARC:S` (formerly D), `FORM:secure-world`, `RCH:normal-world`, `CLS:A1+P3` (deputy plus
  composition mismatch: each side assumes the other validates), `DIR:DEP`, `OL:C`, `F:3` by the reach rule.
- Vector: `CBSS:0.2/CAT:tee/ARC:S/CLS:A1+P3/CH:G/OL:C/F:3/DIR:DEP/CD:0/CX:0/AP:B/TM:I/BR:P/PS:T/DT:N/FORM:secure-world/RCH:normal-world`
  -> **Critical**.

## 5. Host denial of service against a confidential VM (tee, R5)

- Facts: the Linux CoCo threat model states the host keeps full control of guest resources and that host DoS
  against CoCo guests is beyond its scope [5].
- Vector: `CBSS:0.2/CAT:tee/ARC:S/CLS:S3/CH:E/OL:V/F:1/DIR:IN/CD:0/CX:0/AP:B/TM:E/BR:P/PS:T/DT:N/FORM:confidential-vm/RCH:shared-only`
  -> **Advisory**. Note the model *does* include malformed and malicious runtime input from the host [5], so
  a guest crash that is really a parse bug is G1, in model, and gets a tier.

## 6. Battering RAM against SEV-SNP attestation (tee, physical, R5)

- Facts: a low-cost DDR4 interposer creates aliases at runtime, bypassing boot-time alias checks; the
  authors re-enable an attestation breach on patched SEV-SNP and report that Intel and AMD consider physical
  DRAM attacks out of scope for current products [6].
- Vector: `CBSS:0.2/CAT:tee/ARC:S/CLS:L1+O2/CH:S/OL:A/F:4/DIR:IN/CD:0/CX:0/AP:X/TM:E/BR:H/PS:T/DT:N/FORM:confidential-vm/RCH:shared-only`
  -> **Advisory**, base 5. Report the base level in text: an Advisory with base 5 deserves a model-gap
  discussion with the vendor, not silence.

## 7. incus GHSA-92jx-73cc-wf5v (control plane, lateral)

- Facts: on two bucket endpoints the key-disclosure check was evaluated against the requested project, not
  the project holding the bucket, so clients confined to a project that inherits default-project buckets
  received those buckets' S3 keys; the advisory calls it an incomplete fix of GHSA-pf5w-m8m6-5265 and rates
  it Moderate (CVSS 3.1 6.5) [7].
- Vector: `CBSS:0.2/CAT:process/ARC:C/CLS:A4/CH:G/OL:A/F:2/DIR:LAT/CD:0/CX:0/AP:B/TM:I/BR:P/PS:T/DT:N`
  -> **High** (judgement: category `process` because the control plane manages container and VM tenancy;
  family `process-orchestrator`).

## Sources

1. NVD CVE-2019-5736: https://nvd.nist.gov/vuln/detail/CVE-2019-5736
2. NVD CVE-2015-3456: https://nvd.nist.gov/vuln/detail/CVE-2015-3456
3. Xen XSA-479: https://xenbits.xen.org/xsa/advisory-479.html
4. Boomerang (NDSS 2017): https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/boomerang-exploiting-semantic-gap-trusted-execution-environments/
5. Linux CoCo (SNP/TDX) threat model: https://docs.kernel.org/security/snp-tdx-threat-model.html
6. Battering RAM: https://batteringram.eu/
7. incus GHSA-92jx-73cc-wf5v: https://github.com/lxc/incus/security/advisories/GHSA-92jx-73cc-wf5v
