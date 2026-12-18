---
name: sandbox-platform-assurance
description: "Use for kernel and backend qualification, GPU/VFIO and Windows isolation, supervisor trust, supply-chain and dependency reachability, TEE/attestation, Sentry/DPU topology, and hardware evidence limits."
user-invocable: false
---

# Platform, Supply Chain and Hardware Assurance

Use the [scope register](../../../targets/openshell-attack-vectors.md), especially
T sections 16-18, W12-W15/W23-W25/W31-W46/W51, V14-V15/V18 and HF-19-HF-20.
No driver rebinding, host changes, kernel exploits or hardware fault injection
are implied. Begin with source/configuration and exact prerequisite analysis.

## Procedure

1. Record the deployed driver, runtime/image digest, kernel patch level, outer
   seccomp/LSM profiles, namespaces, capabilities, identities, mounts and cgroups.
   Measure mandatory runtime qualification in the actual lab profile; a kernel
   version, advertised feature or source test skip is not qualification.
2. Trace every filter layer and inheritance, Landlock baseline/user intersection,
   procfs/task-memory access, dumpability/core dumps, signal protection, parent
   death and cleanup. Review race/identity invariants around path, PID and FD reuse
   with targeted tests before considering a broad exploitation claim.
3. Assess published kernel/container findings only against the exact vulnerable
   version, architecture, reachable syscall/flags, privileges and runtime profile.
   Preserve Red Hat or other external results as attributed deployments. Container
   root is not host root; guest compromise is not a VMM escape. Never run a live
   host exploit to establish a generic shared-kernel trust assumption.
4. Review driver-specific fence/channel/bootstrap and supervisor placement. For
   Kubernetes inspect rendered resources, admission and additive CNI policies,
   not just template intent. For VM inspect no-NIC/vsock, guest controls and host
   supervisor trust. For WSL measure its actual runtime kernel and outer profiles;
   do not disable host security to satisfy compatibility without explicit approval.
5. Treat MXC/AppContainer and isolation-session as separate implementations:
   filesystem grants/ACLs, configured command identity, proxy opt-in, credential
   path and unsupported feature rejection. Inspect provider_credentials and
   actual publication paths instead of assuming Windows Credential Manager use.
6. For GPUs map device nodes, ioctls, mounts, user-namespace compatibility,
   IOMMU group membership, VFIO ownership, DMA/P2P/NIC paths and teardown. Writable
   procfs alone does not establish forged identity. Driver binding is a host
   mutation and requires separate authorization and recovery planning.
7. Trace installer/update inputs to deployed bytes: pinned release/channel,
   checksums versus signatures, signer identity, provenance issuer/subject/digest,
   CI/build hooks, package privileges, unsigned-RPM and formula/prerelease paths.
   Check registry/cache substitution and which artifact was actually consumed;
   a substituted but never executed artifact is not a demonstrated compromise.
8. Resolve lockfile/SBOM aliases and actual linked dependency versions, advisory
   dates and reachable operations. Review bounded YAML/duplicate/merge/anchor
   behavior and solver complexity/timeouts using native tests. A Rust import name
   does not necessarily identify its package; an exception is not exploit proof.
9. For confidential computing separate build provenance, software evidence,
   authenticated channel identity and live hardware attestation. Require measured
   workload/supervisor identity, verifier policy, freshness/replay protection,
   TCB/revocation handling and attestation-bound credential/CA release evidence.
   Runtime-class extensibility prevents blanket claims about all deployments.
10. For Sentry/BlueField/DOCA map actual paths to remote and local models, GPU/
     NVLink access, DPU coverage, TLS visibility, agent identity and independent
     fail-closed enforcement. Check attested telemetry and measure detection-to-
     quarantine-to-remote-cancellation latency only with real supported hardware.
     Vendor claims and simulated host compromise do not establish those results.

## Deliverable

Per-backend capability and trust matrix, dependency/provenance applicability,
device surface, hardware evidence requests and blockers. Classify absence of a
published audit/spec or hardware lab as an assurance gap, not a demonstrated
vulnerability. Keep hypothetical trusted-component compromise in its own tier.