---
name: untrusted-code-hosting-design-review
user-invocable: false
description: >
  Review a design (before or after launch) for running untrusted code: code interpreters, agent tool sandboxes,
  notebooks, plug-ins, user functions, browser automation. Gives an isolation ladder, ten review questions with
  pass criteria (who is untrusted, kernel sharing, single-use vs pooled, egress default, ambient credentials,
  identity endpoints, VMM or runtime confinement, lifecycle, control plane, agency) and red flags that predict
  the bugs the other skills hunt. Use it when a team asks "is this sandbox design good enough?", when a new
  platform enters the watch list, or to turn a campaign's findings into design guidance. Do NOT use it to hunt
  bugs in an implementation (use the category and lesson skills it hands off to) or to score a confirmed bug
  (severity-triage-cbss).
---

# Untrusted-code hosting design review

Use with the design owner's consent; a review is advice, not a test. Findings that need confirmation go to the
hunting skills listed in section 6.

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `untrusted-code-hosting-design-review.internal.md` from it
(organisation-specific standards the design must also meet).

## 1. Isolation ladder

Pick the rung from **who** is untrusted and **what** shares the host, then check the design reaches it.

| Rung | Mechanism | Kernel shared with host or other tenants? | Typical fit |
|---|---|---|---|
| 1 In-process | language runtime or Wasm SFI only | yes, and the process too | one tenant's own plug-ins, defence in depth inside a stronger rung |
| 2 Same kernel | namespaces, seccomp, Landlock, AppContainer, Seatbelt | yes | one user's own code on their own machine; never alone for mutually untrusting tenants |
| 3 User-space kernel | gVisor Sentry implements the system API and itself uses a reduced host API [1] | reduced | multi-tenant code where VM density is too costly |
| 4 Separate kernel | VM or microVM with a confined VMM [2] | no | multi-tenant untrusted code; GKE Sandbox exists because untrusted code is a risk to the node's host kernel [3] |
| 5 Separate kernel, operator excluded | confidential VM or another TEE form | no, and the host is outside the trust base | when the platform operator must not see the code or data (tee-security) |

A higher rung does not fix the questions below: rung 4 designs still fail through helpers, lifecycle and the
control plane (out-of-sandbox-mediators, sandbox-lifecycle-and-pool-security, control-plane-tenancy-isolation).

## 2. Review questions and pass criteria

| # | Question | Pass | Red flag |
|---|---|---|---|
| Q1 | Who is untrusted: code author, input author (prompt injection), tenant, operator? | written threat model naming each | "the model writes the code, so it is trusted" |
| Q2 | Does untrusted code from different tenants share a kernel? | rung 3+ for multi-tenant | rung 2 for multi-tenant, or rung chosen by an unspecified default [4] |
| Q3 | Single-use or pooled? | single-use, or a reset with a written invariant list | pooling with "we wipe the workspace folder" |
| Q4 | Egress default | deny by default with a narrow allow-list enforced outside the guest; Firecracker, for example, does no traffic filtering and expects it at host level [2] | open egress; allow-lists that include user-content domains; DNS not covered |
| Q5 | Ambient credentials | none inside; injection or brokering outside the sandbox [5] | tokens in environment variables or files the code can read |
| Q6 | Platform identity endpoints | metadata and platform endpoints unreachable or brokered [6][7][8] | "it is a VM, so metadata is fine" |
| Q7 | VMM or runtime confinement | the VMM/runtime runs jailed (seccomp, namespaces, cgroups, unprivileged user) as a second layer [2] | VMM as root, unconfined |
| Q8 | Lifecycle | snapshot/clone uniqueness handled [9]; snapshot files authenticated and encrypted [9]; templates refreshed into running pools | clone-from-snapshot with no generation id; stale templates |
| Q9 | Control plane | every call authorised against the caller for every id; per-end-user separation documented [10][11] | session id as the only key; "the app will separate users" without saying so |
| Q10 | Agency | tools, permissions and autonomy minimised [12]; risky actions need approval | agent can reconfigure its own sandbox or allow-list |

Rule of thumb for parsers in the design: no component should combine untrustworthy input, an unsafe language
and high privilege (Chromium's Rule of 2 [13]). Apply it to every host-side helper.

## 3. Procedure

1. Get the architecture and the stack map (substrate-mapping-and-blast-radius); mark evidence grades.
2. Answer Q1-Q10 with evidence (doc link, config, observation). "Not documented" is a finding.
3. Choose the target rung from Q1-Q2; record the gap between target and actual.
4. For each red flag, open a hunt task in the matching skill (section 6) with a concrete test.
5. Write the review record (section 4) and re-review after any substrate change or new lifecycle feature.

## 4. Review record

```yaml
design: <name>
reviewed: <date>
stack_map: <link to stack map; evidence grades per cell>
target_rung: 4
actual_rung: 4
answers:
  Q1: {status: pass|gap|unknown, evidence: <link>, note: ...}
  # ... Q2-Q10
red_flags: [Q4-dns-not-covered, Q8-no-generation-id]
hunt_tasks: [{skill: out-of-sandbox-mediators, test: egress parser differential}]
```

## 5. Severity notes

A design gap is not a vulnerability until a test confirms it. When confirmed, score with CBSS: rung decides
`CAT` and `CD`; Q4-Q6 failures usually raise `OL` (secrets reachable); Q3 and Q9 failures raise `F` (other
users or tenants reachable).

## 6. Hand-offs

- Q2 and Q7: **vm-hypervisor-security**, **process-container-sandbox-security**, **multi-backend-sandbox-policy**.
- Q4-Q6: **out-of-sandbox-mediators**. Q3 and Q8: **sandbox-lifecycle-and-pool-security**.
- Q9: **control-plane-tenancy-isolation**. Q10: **ai-agent-sandbox-security**. Rung 5: **tee-security**.

## 7. Sources

1. gVisor security model: https://gvisor.dev/docs/architecture_guide/security/
2. Firecracker design (jailer, defence in depth, egress not filtered): https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md
3. GKE Sandbox: https://cloud.google.com/kubernetes-engine/docs/concepts/sandbox-pods
4. Cloud Run execution environments: https://cloud.google.com/run/docs/about-execution-environments
5. Anthropic, Claude Code sandboxing: https://www.anthropic.com/engineering/claude-code-sandboxing
6. AWS, IMDSv2 defence in depth: https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/
7. Azure Instance Metadata Service: https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service
8. Google Cloud metadata server: https://cloud.google.com/compute/docs/metadata/overview
9. Firecracker snapshot support: https://raw.githubusercontent.com/firecracker-microvm/firecracker/main/docs/snapshotting/snapshot-support.md
10. OWASP API Security 2023, API1: https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/
11. Wiz, PEACH: https://www.peach.wiz.io/
12. OWASP LLM06:2025 Excessive Agency: https://genai.owasp.org/llmrisk/llm062025-excessive-agency/
13. Chromium, The Rule of 2: https://chromium.googlesource.com/chromium/src/+/main/docs/security/rule-of-2.md
