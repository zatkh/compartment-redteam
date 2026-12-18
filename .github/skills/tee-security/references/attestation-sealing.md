# Attestation and sealing across TEE forms (lifecycle classes L1, L3)

## Vocabulary (RFC 9334, RATS)

Roles: Attester produces Evidence; Verifier appraises Evidence using Endorsements, Reference Values and an
Appraisal Policy and produces Attestation Results; Relying Party uses the Results under its own policy.
Topologies: passport (Attester carries Results to the Relying Party) and background-check (Relying Party
forwards Evidence to the Verifier). Freshness is established with nonces, timestamps or epoch IDs [1].
CCC describes the same flow: a challenge is sent, the trusted hardware signs evidence, and the verifier
checks reference values and that the evidence includes the challenge [2]. Class L1 in the compartment model
is "measured != running; evidence, appraisal and authorisation conflated" (YAML `classes`).

## Pitfall checklist (each: what to check, how to confirm)

1. **Signature without chain status.** Verifier checks the quote signature but not the vendor chain,
   revocation and TCB status (SVN / TCB level). Confirm by replaying a quote from an out-of-date TCB. CCC:
   TCB recovery exists because a flawed TCB can spoof evidence [2].
2. **Debug state not enforced.** Relying party accepts debug enclaves/TDs. Check SGX attribute DEBUG [3],
   TDX `ATTRIBUTES.DEBUG` (also enables performance monitoring in TDs) [4], VBS
   `IMAGE_ENCLAVE_POLICY_DEBUGGABLE` [5]. Confirm by attesting a debug build against the production policy.
3. **Configuration not measured or not checked.** Host-loaded firmware, kernel, initrd and command line are
   untrusted until attested [6]; IBM SE encrypts kernel, initrd and parameter line [7]; TDX runtime
   measurements extend RTMRs and come with an event log (`tdeventlog` in the canonical/tdx guest) [8].
   Confirm by changing the cmdline/initrd and checking the relying party rejects it.
4. **Evidence not bound to the session.** Report data must bind the nonce and the channel key. TEE.fail:
   GPU attestation not bound to the CVM, so it can be relayed [9]. Confirm with a relay test between two
   lab instances.
5. **Layered attestation collapses to one root.** A TPM-style quote that itself relies on TDX attestation
   adds nothing if TDX attestation falls; TEE.fail forged Azure TPM data in BuilderNet this way [9].
6. **Platform key compromise = fleet impact (F4).** Foreshadow extracted SGX Quoting Enclave keys and, due
   to unlinkable attestation, one machine erodes trust in the ecosystem [10]; TEE.fail extracted the PCK used
   for both SGX and TDX and produced a quote accepted at UpToDate by Intel's QVL [9]; One Glitch extracted
   AMD endorsement keys and derived VCEKs for arbitrary firmware versions [11]; Battering RAM extracted
   scalable SGX's provisioning key [12].
7. **Launch-measurement replay.** BadRAM and Battering RAM captured and replayed SEV-SNP launch digests so a
   backdoored VM attests as genuine [13][12]. TM depends on the vendor model (R5).
8. **Fault/undervolt state.** After Plundervolt, Intel's fix disables the undervolting interface and the
   disabled state is reflected in remote attestation; verifiers must require it [14].
9. **Location and physical trust.** TEE.fail advises not to trust an attestation report without knowing the
   machine's location while interposers are out of the vendor model [9].
10. **Verifier/key-release service is in the TCB.** NVIDIA lists verifier, reference values and key-release
    services as part of the TCB even when outside the CVM [15].

## Sealing and rollback (L3)

- **Policy.** SGX sealing keys derive from enclave identity (measurement) or signer identity, with the
  security version as a key-derivation input [3]. For any TEE, check that a version/SVN enters key
  derivation so an older, vulnerable build cannot derive keys for data sealed by a newer build, and that
  signer-based policies do not let unrelated enclaves from the same signer unseal. Confirm by attempting
  to unseal with a lower-SVN build and with a different product from the same signer.
- **Key extraction.** With extracted SGX sealing keys an attacker can modify and re-seal data with a valid
  MAC [10].
- **Freshness of sealed state.** pKVM encrypted storage has no rollback protection at encryption-block
  granularity [16]; Apple SEP uses its Secure Storage Component for anti-replay services [17]. Ask where
  the monotonic counter lives and who can reset it.
- **Code rollback.** TrustZone TAs/TEE OS images signed with the same key and no anti-rollback can be
  downgraded [18]; TDX enforces NP-SEAMLDR anti-rollback and records the lowest SVN run in a boot cycle [4];
  Pluton uses rollback protection for its firmware [19].

## Sources

1. https://www.rfc-editor.org/rfc/rfc9334
2. https://confidentialcomputing.io/wp-content/uploads/sites/10/2023/03/CCC-A-Technical-Analysis-of-Confidential-Computing-v1.3_unlocked.pdf
3. https://eprint.iacr.org/2016/086
4. https://services.google.com/fh/files/misc/intel_tdx_-_full_report_041423.pdf
5. https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves-dev-guide
6. https://docs.kernel.org/security/snp-tdx-threat-model.html
7. https://www.ibm.com/docs/en/linux-on-systems?topic=kvm-secure-execution
8. https://github.com/canonical/tdx
9. https://tee.fail/
10. https://foreshadowattack.eu/
11. https://arxiv.org/abs/2108.04575
12. https://batteringram.eu/
13. https://badram.eu/
14. https://plundervolt.com/
15. https://docs.nvidia.com/confidential-computing/virtual-machines/threat-model
16. https://source.android.com/docs/core/virtualization/security
17. https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web
18. https://arxiv.org/abs/1707.05082
19. https://learn.microsoft.com/en-us/windows/security/hardware-security/pluton/microsoft-pluton-security-processor
