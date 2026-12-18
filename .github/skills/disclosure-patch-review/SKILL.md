---
name: disclosure-patch-review
user-invocable: false
description: >
  Coordinated disclosure of compartment-boundary vulnerabilities and review of the vendor's fix for
  completeness. Covers choosing the channel and timeline per vendor (CERT Guide to CVD, Xen security policy,
  Linux kernel security-bugs process, GitHub private vulnerability reporting, the MSRC report page, Intel PSIRT
  advisories in intel/security-center, Arm Product Security Center, Chromium VRP, TF-A advisories), writing a
  report maintainers can act on (including rules for AI-assisted findings), and checking a patch for
  incomplete-fix patterns before and after release. Use it once a finding is confirmed and scored, and again
  when the vendor shares or ships a fix. Do NOT use it to score (use severity-triage-cbss), to search for
  variants in other code (use variant-analysis) or for internal escalation paths (see the internal overlay).
---

# Disclosure and patch review

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `disclosure-patch-review.internal.md` from it.

## 1. Scope and mental model

- **CVD** is gathering information from finders, coordinating it between stakeholders and disclosing the
  vulnerability and its mitigations, including to the public (CERT/CC definition) [1]. For boundary bugs the
  stakeholder set is often wider than one vendor: a class can span implementations (GHCB/GHCI/RSI, several
  VMMs serving the same virtio device, several OCI runtimes).
- **Ground rules of this pack**: test only systems you own or are authorised to test; findings and hunts are
  embargoed and live in the private overlay; no weaponised exploit code in reports or public records; public
  KB records only after the vendor's disclosure.
- **Patch review is part of disclosure.** Project Zero defines a fix as complete only if it is *correct*
  (fixes the bug fully) and *comprehensive* (covers all variants), and found that vendors often block only the
  path shown in the proof of concept [2][3].

## 2. Where it applies (by compartment category)

| Category / component | Channel | Timeline facts | Public example |
|---|---|---|---|
| vm: Xen hypervisor, device model, PV backends, toolstack | email to the Xen security team (address on the policy page) [4] | default: one working week to predisclosure advisory, two working weeks to publication; immediate publication if exploited in the wild [4] | XSA-479 [5] |
| process / vm / tee in Linux (namespaces, seccomp, KVM, CoCo guest code) | the subsystem maintainers, Cc the kernel security team when needed; plain-text email only [6] | release may be deferred at most 7 calendar days from the start of the release process, 14 in exceptional cases; contact linux-distros only after a fix is accepted [6] | Linux CoCo threat model as scope reference [7] |
| GitHub-hosted runtimes and monitors (runc, Firecracker, Wasmtime, gVisor, OP-TEE, Kata, SVSM, TF-RMM ...) | private vulnerability reporting when enabled, otherwise SECURITY.md [8] | form requires summary, details, proof of concept and impact by default; per-reporter limits of 25 reports per 24 h across repos and 5 per repo [8] | incus GHSA-92jx-73cc-wf5v [9] |
| browser (Chromium renderer, Mojo, V8 sandbox) | Chrome Vulnerability Reward Program, linked from the Chromium reporting page [10] | Chromium aims to ship S0 fixes in under 30 days and S1 in under 60; critical details may be public after 60 days, or 7 if exploited [11] | severity examples in [11] |
| Windows, Hyper-V, VBS enclaves, Edge | MSRC researcher portal [12] | per MSRC process | - |
| Intel SGX / TDX | Intel PSIRT; advisories also published as machine-readable `INTEL-SA-*.JSON` files with SHA-256 sums in intel/security-center [13] | per Intel PSIRT | - |
| AMD SEV-SNP / ASP firmware | AMD product security [14] | per AMD PSIRT; bulletins such as AMD-SB-7008 [15] | Zenbleed bulletin [15] |
| Arm architecture, CCA, TrustZone IP | Arm Product Security Center: report form plus Security Bulletins, Updates and Articles [16] | per Arm | - |
| TF-A (EL3 monitor, SPM) | per the TF-A project; advisories TFV-1 onward in the TF-A docs [17] | per project | TF-A advisory list [17] |
| multi-vendor class | CERT/CC as coordinator [1] | negotiated | - |

## 3. Hunt checklist (procedure)

### 3.1 Before reporting

1. **Reproduce on the latest release or tree.** The kernel team requires an exact version or commit ID and
   notes that many reports concern already-fixed bugs [6]. Do the same for every vendor.
2. **Confirm the boundary is in the vendor's model.** Kernel: does the issue cross a trust boundary on a
   correctly configured production system [6]? Xen: is the feature security-supported per SUPPORT.md [4]?
   CVMs: is the attacker position in the implementation's model (R5) [7]?
3. **Score** with severity-triage-cbss and translate to the vendor's scale (Chromium S0-S3 [11]; CVSS v4 for
   most others). Never send only a CBSS tier.
4. **Run variant-analysis** on the root cause and decide which variants go into this report and which need
   separate reports (the kernel asks for one message per issue unless the same maintainers fix them in one
   commit [6]).
5. **Find every affected party**: other implementations of the same interface, downstream distributions,
   cloud operators. Xen states it will try to bring other affected projects into the advisory process [4];
   for classes across vendors consider CERT/CC [1].

### 3.2 Write the report

6. **Required content** (kernel list, a good default everywhere [6]): affected versions/commit; problem
   description with traces; a low-dependency reproducer (source or script, not binaries) and how to confirm
   it triggered; conditions (config, privileges, timing); suspected location; a tested fix if you have one
   (kernel: with a `Fixes:` tag); mitigations.
7. **Boundary-specific content**: the gate (from the inventory), direction and attacker position, the
   violated assumption, class code and vector, the security model or document that puts it in scope, and the
   variant list.
8. **AI-assisted findings.** The kernel process treats bugs found with AI assistance as effectively public:
   publish only the fix and description, never the reproducer, and keep reports short, plain text, with
   verifiable impact statements rather than speculative consequences [6]. GitHub's form has an explicit
   "I used AI assistance" option [8]. Disclose AI assistance honestly everywhere.
9. **Format**: plain text for kernel lists (no Markdown, no archives or PDFs) [6]; the vendor form otherwise.
   Reproducers are shared privately with maintainers only [6].
10. **No weaponisation.** Describe what to check and which harness reproduces the fault; do not attach
    exploit chains unless the vendor explicitly asks and policy permits.

### 3.3 During the embargo

11. **Track the clock** per vendor (section 2). Record dates: report, acknowledgement, fix available,
    predisclosure, publication.
12. **Respond fast.** The kernel team drops reports whose questions stay unanswered for 7 days [6].
13. **Respect predisclosure rules.** Xen predisclosure members may share only the existence of an issue, the
    XSA number and the planned date with their users before the embargo ends [4].
14. **If exploitation in the wild appears**, tell the vendor immediately; Xen publishes at once in that
    case [4] and Chromium treats it as P0 with a 7-day SLO [11].

### 3.4 Review the patch (before and after release)

15. **Root cause or symptom?** Map the patch to the one-sentence root cause. If it guards the PoC input or
    one caller, it is incomplete; enumerate other paths (callers, compat entry points, error/retry paths)
    and test each [3].
16. **Both bounds and all widths.** Project Zero cites a fix that added an upper bound on a size but no lower
    bound [3]. Check signedness and integer width at the boundary too.
17. **Right principal and scope.** The incus advisory is an incomplete fix in which a check was evaluated
    against the requested project instead of the project holding the resource [9]. Verify which identity,
    tenant, VM or world each check uses.
18. **Single fetch.** For shared-memory gates, validation must happen on a private copy and the use must
    read the copy (O1). Re-check after refactors.
19. **Fix vs mitigation.** A detection or configuration check can be bypassed by a stronger attacker
    position: BadRAM led to boot-time alias checks [18], and Battering RAM bypassed them with runtime
    aliasing on SGX and SEV-SNP [19]. Label mitigations as such in the record.
20. **Backports.** Confirm every supported branch is fixed; Xen ships patches for supported stable branches
    and advises downstreams to update to the tip of the stable branch first [5].
21. **Regression test.** Ask for one or contribute it; regressions recur (WebKit CVE-2022-22620 was fixed
    in 2013 and regressed in 2016 [3]).
22. **Cross-implementation fixes.** Check the analogue implementations from variant-analysis; report there
    separately if affected.
23. **After publication**: promote the public advisory into the KB (`kbq.py promote ...`), link `variant_of`
    and `discloses` relations, and move hunt records to `confirmed` or `rejected`.

## 4. Tools and harnesses

| Tool | Link | Good for | Licence (if stated) |
|---|---|---|---|
| CERT Guide to CVD | [1] | process, roles, troubleshooting multi-party cases | see site |
| GitHub private vulnerability reporting | [8] | reporting to repos with the feature enabled; temporary private forks for fixes | GitHub terms |
| BinDiff | [20] | verifying a binary-only vendor fix | Apache-2.0 [20] |
| `kbq.py promote`, `kbq.py variants --write` | sandbox-vuln-kb | recording disclosed advisories and hunt outcomes | KB |
| Intel advisory JSON | [13] | machine-readable advisory ingestion and integrity check | see repo |

## 5. Severity notes

- Report demonstrated impact; vendors (and the kernel doc explicitly) discount speculative consequences [6].
- Expect the vendor's rating to differ from CBSS: CVSS rates the vulnerable component, Chromium rates
  end-to-end user impact, CBSS rates the broken promise. Give the vendor its own scale and keep CBSS for your
  portfolio.
- Out-of-model findings (`TM:E`) are still worth reporting as model notes, framed as such; vendors may
  answer with a scope statement, as Intel and AMD did for physical DRAM attacks [19].
- An incomplete fix is a new vulnerability with its own identifier and score (incus [9]).

## 6. Public case studies

1. Xen security policy and XSA-479 lifecycle (patch per stable branch) [4][5].
2. Linux kernel security process, including AI-assisted reports [6].
3. incus GHSA-92jx-73cc-wf5v, an incomplete fix disclosed as its own advisory [9].
4. Project Zero findings on incomplete and regressed patches [2][3].
5. BadRAM countermeasures and their bypass by Battering RAM; vendor scope responses [18][19].
6. TF-A security advisories TFV-1 onward [17].
7. Chromium severity, SLOs and disclosure windows [11].

## 7. Hand-offs

- Need a score or vendor-scale mapping -> **severity-triage-cbss**.
- Need variants before reporting, or to test a fix's coverage -> **variant-analysis**.
- Evidence package and reproducibility check -> **redteam-evidence-gate**.
- Track the public advisory and ingest it -> **literature-monitoring**, **sandbox-vuln-kb**.
- Domain context for the vendor's model -> **tee-security**, **vm-hypervisor-security**,
  **browser-sandbox-security**, **process-container-sandbox-security**, **firmware-boot-attestation-chain**.

## 8. Sources

1. CERT Guide to Coordinated Vulnerability Disclosure: https://certcc.github.io/CERT-Guide-to-CVD/
2. Project Zero, Déjà vu-lnerability: https://projectzero.google/2021/02/deja-vu-lnerability.html
3. Project Zero, 2022 0-day in-the-wild exploitation so far: https://projectzero.google/2022/06/2022-0-day-in-wild-exploitationso-far.html
4. Xen Project security policy: https://xenproject.org/developers/security-policy/
5. Xen XSA-479: https://xenbits.xen.org/xsa/advisory-479.html
6. Linux kernel security bugs: https://docs.kernel.org/process/security-bugs.html
7. Linux CoCo (SNP/TDX) threat model: https://docs.kernel.org/security/snp-tdx-threat-model.html
8. GitHub, privately reporting a security vulnerability: https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability
9. incus GHSA-92jx-73cc-wf5v: https://github.com/lxc/incus/security/advisories/GHSA-92jx-73cc-wf5v
10. Chromium, reporting security bugs: https://www.chromium.org/Home/chromium-security/reporting-security-bugs/
11. Chromium severity guidelines: https://chromium.googlesource.com/chromium/src/+/main/docs/security/severity-guidelines.md
12. MSRC report a vulnerability: https://msrc.microsoft.com/report/
13. Intel security-center advisories: https://github.com/intel/security-center/tree/main/advisories
14. AMD product security: https://www.amd.com/en/resources/product-security.html
15. AMD-SB-7008 (Zenbleed): https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7008.html
16. Arm Product Security Center: https://developer.arm.com/Arm%20Security%20Center
17. TF-A security advisories: https://tf-a.docs.trustedfirmware.org/en/stable/security_advisories/index.html
18. BadRAM: https://badram.eu/
19. Battering RAM: https://batteringram.eu/
20. BinDiff: https://github.com/google/bindiff
