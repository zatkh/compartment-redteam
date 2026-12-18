---
name: control-plane-tenancy-isolation
user-invocable: false
description: >
  Hunt logic bugs in the control plane that creates, routes, executes in, reads from and deletes sandboxes:
  sandbox and session identifiers used as authorisation keys, caller-chosen or reusable ids, request routing,
  per-user separation inside one shared project or API key, pool and claim APIs, file and log APIs scoped by
  session, management endpoints reachable from inside a sandbox, and features switched on by default. These
  bugs bypass the isolation mechanism without breaking it, need no memory corruption and often reach every
  tenant. Use it for any hosted code-execution, notebook, agent or browser sandbox service. Do NOT use it for
  escapes through the mechanism itself (category skills) or for lifecycle state such as residue and clone
  uniqueness (sandbox-lifecycle-and-pool-security).
---

# Control-plane tenancy isolation

Authorised research only. Use two or more test tenants you control; never touch real customer sandboxes.

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `control-plane-tenancy-isolation.internal.md` from it.

## 1. Scope and mental model

Isolation has two halves: the mechanism that separates sandboxes at run time, and the control plane that
decides **whose** sandbox a request reaches. The second half is ordinary multi-tenant web-API logic, so it
fails in ordinary ways: object-level authorisation, where the server trusts an object id sent by the client
(OWASP API1 [1], CWE-639 [2]); shared infrastructure behind a per-tenant facade (Azurescape: a malicious tenant
took over the shared cluster and other tenants' containers [3]); and features turned on by default (ChaosDB: a
notebook feature enabled automatically for every account let a notebook container escalate into other
customers' notebooks and harvest their keys [4]). Wiz's PEACH framework grew out of such cross-tenant cases
(ChaosDB, ExtraReplica, AttachMe, Hell's Keychain) and reviews tenant isolation along five hardening axes:
privilege, encryption, authentication, connectivity and hygiene [5][6][7].

| Model field | Value |
|---|---|
| Category | the category of the sandbox whose boundary is bypassed (`process`, `vm`, `language`) |
| Archetype | `C` Contain |
| Direction | `LAT` (tenant to tenant, user to user); `OUT` when the sandbox reaches management APIs |
| Dominant classes | `G5` caller identity and gate authorisation, `A4` lateral movement through a shared service, `P1` incomplete mediation, `P3` composition mismatch (platform and app each assume the other maps users to sandboxes), `A2` over-privileged control-plane component, `S3` resource exhaustion across tenants |

## 2. Attack surface map

| Surface | Untrusted party | Classes | What to check |
|---|---|---|---|
| Sandbox/session id in API calls (execute, upload, download, list, delete) | other tenant, other end-user | `G5`, `A4` | id is authorised against the caller on every call, not only on create [1][2] |
| Who chooses the id | caller | `G5`, `P3` | caller-chosen ids let user B name user A's sandbox; ids reused after delete resurrect access |
| One project key, many end-users | end-users of an app built on the platform | `P3` | the platform isolates projects; the app must isolate its users; check both sides document this |
| Routing (front door, cell, region, pool slot) | other tenant | `A4`, `G3` | after a slot or address is reused, requests for the old id must not land in the new sandbox |
| Pool and claim APIs | concurrent clients | `G3`, `A4` | ownership transfer is atomic (see sandbox-lifecycle-and-pool-security) |
| File, log and artefact stores per session | other session | `G2`, `A4` | path and key scoping per session; listing endpoints |
| Management plane reachable from the sandbox | code inside the sandbox | `A2`, `P1` | network reachability of orchestration APIs; container-deployment and escape techniques ATT&CK T1610 and T1611 [8][9] |
| Features on by default | any tenant | `P4` | ChaosDB pattern [4]: a hosted code environment added to every account |
| Shared clusters and nodes | co-tenant | `A4`, `P5` | Azurescape pattern [3] |

## 3. Hunt checklist

1. **Inventory the API.** Every operation, every id type it takes (sandbox, session, file, claim, job, pool),
   and which credential it accepts (tenant key, project key, end-user token, sandbox-internal token).
2. **Two-tenant authorisation matrix.** For each operation x id type, call with: own id; another end-user's id in
   the same project; another tenant's id; a deleted id; a guessed or sequential id. Oracle: any success other
   than the first.
3. **Id lifecycle.** Who generates ids, how random, whether caller-supplied ids are accepted, whether ids are
   reused after delete, how long tokens survive deletion.
4. **Composition (P3).** Read the platform docs for who must map end-users to sandboxes. If the platform says the
   app does it, test a sample app and the docs' own examples; if nobody says, that is a finding lead.
5. **Routing after reuse.** Delete a sandbox, create another that lands on the same slot or address, and send
   requests with the old id or old routing token.
6. **From inside out.** Inside a test sandbox, enumerate reachable control-plane endpoints and tokens. Check
   whether a sandbox-internal token can act on other sandboxes (`A2`). Hand off identity endpoints to
   out-of-sandbox-mediators.
7. **Default-on features.** List features enabled for every account (notebooks, previews, connectors). Each one
   is new tenant-facing surface that customers did not opt into [4].
8. **PEACH review.** For each tenant-facing interface record the boundary it relies on and score the five PEACH
   axes [5]; weak hygiene (leftover secrets and logs) often supplies the second step of a chain.
9. **Cross-tenant exhaustion.** Can one tenant starve a shared pool, scheduler or proxy (`S3`)? Usually
   availability only, but pool starvation can force fallback to a weaker substrate (multi-backend-sandbox-policy).

## 4. Tools and harnesses

| Tool | Use | Source |
|---|---|---|
| OWASP API Security Top 10, API1 | test design for object-level authorisation | [1] |
| PEACH | tenant-isolation review template | [5] |
| Two-tenant matrix runner | any HTTP client scripted over the inventory; keep results as evidence | n/a |

## 5. Severity notes (CBSS v0.2)

- `OL` follows what the other tenant's sandbox gives: execute in it (`C`), read or write its files (`A`).
- `F:2` for one project or organisation, `F:3` or `F:4` when any tenant's id works.
- `CD:0` is common: no other layer checks ownership once the control plane routes the call.
- `AP:B` when only a normal tenant account is needed; `AP:U` when the victim must share an id or link.
- Do not label these as mechanism escapes; the mechanism held. Record the bypassed category and `G5`/`A4`.

## 6. Public case studies

1. Azurescape: cross-tenant takeover through a shared multitenant cluster under a container service [3].
2. ChaosDB: default-on notebook feature, privilege escalation into other customers' notebooks, key theft [4].
3. ExtraReplica: cross-account database vulnerability in a managed PostgreSQL service [6].
4. Hell's Keychain: supply-chain path in a managed PostgreSQL service [7].
5. OWASP API1 broken object-level authorisation as the generic pattern [1].

## 7. Hand-offs

- Pool claims and recycled slots: **sandbox-lifecycle-and-pool-security**.
- Tokens and metadata endpoints visible inside the sandbox: **out-of-sandbox-mediators**.
- Agent-driven misuse of control-plane tools: **ai-agent-sandbox-security**.
- Fan-out: **substrate-mapping-and-blast-radius**; scoring: **severity-triage-cbss**; reporting: **disclosure-patch-review**.

## 8. Sources

1. OWASP API Security 2023, API1 broken object level authorization: https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/
2. CWE-639: https://cwe.mitre.org/data/definitions/639.html
3. Unit 42, Azurescape: https://unit42.paloaltonetworks.com/azure-container-instances/
4. Wiz, ChaosDB: https://www.wiz.io/blog/chaosdb-how-we-hacked-thousands-of-azure-customers-databases
5. Wiz, PEACH tenant isolation framework: https://www.peach.wiz.io/
6. Wiz, ExtraReplica: https://www.wiz.io/blog/wiz-research-discovers-extrareplica-cross-account-database-vulnerability-in-azure-postgresql
7. Wiz, Hell's Keychain: https://www.wiz.io/blog/hells-keychain-supply-chain-attack-in-ibm-cloud-databases-for-postgresql
8. MITRE ATT&CK T1610 Deploy Container: https://attack.mitre.org/techniques/T1610/
9. MITRE ATT&CK T1611 Escape to Host: https://attack.mitre.org/techniques/T1611/
