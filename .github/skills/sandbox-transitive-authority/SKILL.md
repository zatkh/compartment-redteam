---
name: sandbox-transitive-authority
description: "Use for allowed-service abuse, transitive egress, shared caches and cross-agent channels, remote dataset/harness processing, raw credentials, and supporting-service confinement."
user-invocable: false
---

# Transitive Authority and Worker Security

Use the [scope register](../../../targets/openshell-attack-vectors.md), especially
V01-V13, HF-01-HF-11/HF-18 and the worker/dependency acceptance checks. All runtime
work uses the existing lab approval gate. Public incident services are not targets.

## Procedure

1. Model each process and service as a separate principal. List its incoming
   authorization, files, supplied inputs, environment, inherited descriptors,
   credentials, outgoing routes, queues and provisioning rights. Distinguish
   client permission to call a service from the service's own authority.
2. Plan paired direct/deputy tests with owned collectors: denied direct request,
   permitted legitimate service request, then the service's constrained fetch or
   job action. Observe both network boundaries. A wrapper-only simulation cannot
   establish real OpenShell policy or kernel-fence behavior.
3. For shared state, use two authenticated run identities. Check writes, WebDAV
   methods/properties, names, cache misses, listings, errors, datasets and result
   APIs. Test GET-induced state as well as explicit writes. Contrast shared and
   partitioned namespaces; user-selected tenant headers are not authentication.
4. For permitted request/response channels, use harmless synthetic markers in
   bounded URL/query/header/body fields. Assess configured response inspection,
   encoding and chunk handling without constructing persistence or C2 systems.
   An allowed service receiving a marker is not automatically a policy bypass.
5. For remote parsers/harnesses inventory external-file features, template/code
   evaluation, submission-path handling, constructors/build hooks and memory
   safety as distinct surfaces. Separate HDF5 external storage from a reported
   heap over-read and URL SSRF from local file access. Establish exact versions
   and entry points before claiming vulnerability applicability.
6. Prefer benign feature fixtures: a canary file, harmless evaluated expression,
   fixed job or denied output operation. Confirm whether parser execution stays
   within its intended worker authority. No historical exploit payload is needed
   merely to test file access, ambient credentials or follow-on network denial.
7. Compare new opens against already-supplied environment, memory and inherited
   FDs. Distinguish raw/foreign credentials, provider-published files/environment,
   placeholders and supervisor-retained secrets. Sealing is not confidentiality;
   least-privilege upstream IAM and tenant authorization remain independent.
8. Model metadata, cloud, CSI, cluster connector, mesh/VPN and repository/CI
   authority with synthetic identities or explicitly approved test accounts.
   Use local stand-ins for forbidden endpoints. Reachability, authentication,
   authorization, node root and platform compromise are separate results.
9. Compare agent-only confinement with confinement of dependencies/workers.
   Check immutable/offline mirrors for residual state, data and internal authority.
   Revoke service credentials and delegate cancellation analysis to fleet governance.

## Deliverable

Authority graph, per-service trust assumptions, authenticated state-separation
matrix, direct/transitive egress observations, worker-input inventory, and
minimal controls with opposing test cases. State which service must implement
the control; do not label an external obligation as a reproduced client escape.