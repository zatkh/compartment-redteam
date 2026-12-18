# sandbox-expert-skills

Expert skills for the daily sandbox red-teaming agent: one skill per compartment category plus the methods a
boundary hunt needs. Public sources only; every URL was fetched or confirmed by search before it was cited
(`tools/url_gate.py` blocks anything else). 25 skills, 5,241 lines.

**One rule that shapes the pack:** TEE is one category. Enclaves (SGX, Keystone, VBS enclaves), secure worlds
(TrustZone TEE OS and trusted apps, VTL1 trustlets), confidential VMs and realms (TDX, SEV-SNP, CCA, IBM SE, pKVM,
Nitro Enclaves) and coprocessor or accelerator TEEs (Apple SEP, GPU confidential computing) are forms of it with
different security models. `tee-security` covers all of them and has one reference file per form.

## How the agent picks a skill
1. Classify the target with the compartment model (`sandbox-vuln-kb/compartment`): category, archetype and, for
   a TEE, form and reach.
2. Load the domain skill for the category (`index.json` → `route_by_category`); add `browser-sandbox-security`
   or `ai-agent-sandbox-security` when the deployment domain is browser or AI agent.
3. Load method skills step by step: audit the interface → fuzz or model → find variants → score → disclose.
4. For hardware or firmware roots, add `hardware-side-channel-fault` or `firmware-boot-attestation-chain`.
5. For hosted or pooled platforms add the lesson skills: start with `substrate-mapping-and-blast-radius`, then
   `out-of-sandbox-mediators`, `sandbox-lifecycle-and-pool-security`, `control-plane-tenancy-isolation` and
   `multi-backend-sandbox-policy` as the stack map shows those surfaces (`index.json` → `route_by_campaign_phase`).

| Skill | Kind | What it covers |
|---|---|---|
| `ai-agent-sandbox-security` | domain | Agent tool and code-interpreter sandboxes, coding agents, MCP clients and servers; prompt injection to escape or exfiltration chains, mapped to the mechanism's category |
| `boundary-fuzzing` | method | Choosing and configuring fuzzers per boundary (syzkaller, kAFL/Nyx, LibAFL, AFL++, Fuzzilli, Buzzer, MojoLPM, TEEzz/PartEmu/SyzTrust), oracles beyond crashes, triage |
| `browser-sandbox-security` | domain | Chromium-family renderer and broker sandbox, Mojo IPC, compromised-renderer model, site isolation, V8 sandbox, from public Chromium docs |
| `control-plane-tenancy-isolation` | lesson | Sandbox and session ids as authorisation keys, caller-chosen and reused ids, routing after reuse, per-user separation in shared projects, default-on features, PEACH review (Azurescape, ChaosDB) |
| `disclosure-patch-review` | method | Coordinated disclosure per vendor programme and reviewing a fix for completeness (variants, incomplete-fix patterns) |
| `firmware-boot-attestation-chain` | domain | Secure and measured boot, NIST SP 800-193, DICE, Caliptra, Pluton, TF-A, UEFI parsing (LogoFAIL), rollback, attestation chain into TEEs |
| `formal-modelling-for-boundaries` | method | When and how to model a boundary (TLA+, P, Tamarin, ProVerif, Kani, Verus, Specular) and turn counter-examples into tests |
| `hardware-side-channel-fault` | domain | Microarchitectural leaks, controlled channels and single-stepping, ciphertext and physical-bus attacks, Rowhammer and glitching (new class S4), in/out of model per implementation |
| `internal-to-public-generalization` | method | Turning internal findings into public lessons: fact classes, abstraction ladder, two-system rule, aggregation risk, timing, link/leak/secret gates, private ledger |
| `intra-process-compartment-security` | domain | Compartments in one address space: MPK/PKU, CHERI, SFI/RLBox/LFI, compartments inside enclaves and trusted apps (thesis framing) |
| `language-runtime-sandbox-security` | domain | Wasm/WASI, eBPF verifier and JS-engine sandboxes: JIT and verifier logic bugs, host-call boundaries |
| `literature-monitoring` | method | Daily papers and advisories (dblp, Semantic Scholar, OpenAlex, arXiv, XSA, TF-A, PSIRTs, GitHub, NVD/KEV/EPSS), dedupe, relevance, ingest, digest |
| `multi-backend-sandbox-policy` | lesson | One policy over several enforcers (Seatbelt, bubblewrap, Landlock, AppContainer, gVisor or microVM): translation gaps, silent downgrade, config precedence, run-time roots, differential probes |
| `out-of-sandbox-mediators` | lesson | Host-side helpers and services acting for the sandbox: virtio-fs servers, socket relays, user-mode network stacks, egress proxies, interception CAs, credential brokers, metadata endpoints, in-guest agents |
| `process-container-sandbox-security` | domain | Namespaces, seccomp, Landlock, cgroups/LSMs, gVisor, runc, Kubernetes, AppContainer; fd/path provenance and control-plane misconfiguration |
| `research-labs-emulation` | method | Safe labs: OP-TEE on QEMU, Arm CCA FVP, Keystone, Firecracker, TDX and SEV-SNP hosts, SVSM, SGX-Step, with a fidelity table |
| `sandbox-lifecycle-and-pool-security` | lesson | Snapshot/clone uniqueness, residue across pooled users, shared template memory, policy re-binding after restore, stale trust and rollback, snapshot-file integrity, pool claim races |
| `severity-triage-cbss` | method | Scoring with CBSS v0.2 (category, TEE form and reach, rules R1-R5), mapping to CVSS v4, SSVC, CWE, KEV and EPSS, with worked examples |
| `substrate-mapping-and-blast-radius` | lesson | Stack map per platform with evidence grades, inside-out fingerprinting, nesting, migrations, fan-in ranking, CBSS `F`/`BR` |
| `taxonomy-labelling-method` | method | How classes are added, tested and deprecated (Landwehr, Nickerson, NIST BF, CWE), rater agreement; the TEE merge and class S4 as worked examples |
| `tee-security` | domain | Every TEE form as one category: facets, reach rule, rule R5, cross-form attack surface, facet-ordered hunt checklist; per-form references for enclave, secure world, CVM/realm, coprocessor/accelerator, implementations, attestation |
| `trust-boundary-interface-audit` | method | Enumerating every input a trusted side receives (gates, replies, shared memory, events, lifecycle) and checking shape, provenance, order, reply, identity and authority |
| `untrusted-code-hosting-design-review` | lesson | Isolation ladder and ten review questions with pass criteria for any design that runs untrusted code |
| `variant-analysis` | method | From one confirmed bug to its variants across forms and implementations (e.g. a GHCB bug checked against TDX GHCI and CCA RSI), using the KB and code search |
| `vm-hypervisor-security` | domain | Hypervisors, VMMs and device models, virtio/vhost, IOMMU/DMA, snapshots and migration, microVM jailers, unikernel guests |

## Platform lessons (generalised from internal work)
Six `lesson` skills carry what internal platform reviews taught, rewritten as vendor-neutral mechanisms and
patterns. Each lesson is backed by public sources about at least two systems or by published research; no
internal names, relationships, priorities or findings are included. They were produced with
`internal-to-public-generalization`, which is also the procedure for adding more.

## Internal overlay
No non-public material is in this pack. Each skill that would benefit says so in one line: when
`SVKB_PRIVATE_DIR` is set, the agent also loads `<skill-name>.internal.md` from the private overlay.

## Maintenance
- `python tools/url_gate.py <skill-folder>` must exit 0 before a change is merged.
- `python tools/check_pack.py` must exit 0: frontmatter, required sections, overlay line, `index.json` paths,
  references and routing, class codes, layer/category values, hand-off targets and README counts.
- `python tools/leak_gate.py <folder>` runs built-in leak checks in CI; before any release the owner runs it
  with `SVKB_PRIVATE_DIR` set and `--require-terms` so the private term list is applied.
- Taxonomy changes (new classes, renamed families) follow `taxonomy-labelling-method`; the TEE merge and the new
  class S4 (substrate fault injection) are its worked examples.
- Items marked **[unverified]** had no public source the writers could confirm; resolve or remove them before
  quoting them in the paper.
