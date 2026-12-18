---
name: sandbox-vuln-kb
description: >
  Knowledge base, taxonomy and daily workflow for finding logic and systemic vulnerabilities where
  untrusted input crosses into trusted code in sandboxes, microVMs/VMMs, hypervisors, TEEs of every form
  (enclaves incl. VBS enclaves, TrustZone/VTL1 secure worlds, confidential VMs/realms), browser sandboxes and AI-agent sandboxes (hosted microVM sandboxes, Kata,
  gVisor, Wasm, Hyperlight, MXC, local coding-agent sandboxes, MCP). Use it to: look up known CVEs, incidents,
  papers and bug-finding tools for a sandbox or interface; triage new advisories/papers from public feeds;
  classify a bug by boundary, interface and violated trust assumption; generate cross-product
  variant-hunt hypotheses; find under-tested interfaces; run the daily sandbox research loop. Its compartment
  module (compartment/SKILL.md) labels and scores boundary bugs with the compartment model and CBSS, retrieves
  analogous labelled advisories, and builds retrieval, fine-tuning and evaluation data for that task.
user-invocable: false
---

# Sandbox vulnerability knowledge base

**Core pattern.** A trusted component consumes structured input from a less-trusted side and trusts its
**shape**, **order**, **timing** or **provenance** (extensions: identity, completeness, uniqueness).
Every record is tagged on that pattern so a bug in one sandbox becomes a hunt in every other sandbox
that exposes the same interface. Read `reference/pattern.md` once per session.

**Seed content** (public sources only, reviewed 26 Nov 2026): 142 products (19 cloud and OS platforms,
10 MXC backends, 46 substrates, 46 industry platforms, 21 components), 62 vulnerabilities/incidents
(47 curated, 15 stubs) and 159 works (88 systems, 32 attacks, 24 tools, 15 benchmarks). Private
material (internal platform details, target priorities, hunts) is never part of this package; it
lives in an optional private overlay (see *Private overlay*).

## Ground rules (always)
1. **No invention.** Never create a CVE id, version range, repo, licence or quote. Every new record cites a
   source URL. Weak or single-source facts get `unverified: true`.
2. **Tags come only from `taxonomy/taxonomy.yaml`** (`kbq.py vocab`). If nothing fits, propose a taxonomy
   change in the PR; do not improvise values.
3. **Private stays private.** Everything from the private overlay (`SVKB_PRIVATE_DIR`): records with
   `internal: true`, priorities, hunts, case numbers and internal links never go into this package,
   public issues, PRs to public projects or web search queries. Only add facts to `kb/` that a public
   source supports, and cite that source. Shareable builds exclude private data by default.
4. **Hunts are embargoed.** Test only systems you own or are authorised to test, never production
   tenants or other customers. Report confirmed issues through the vendor's coordinated disclosure
   programme.
5. **Feeds write only to `kb/_inbox/`.** Curated records change through `kbq.py promote` or a reviewed PR.
6. **Write in your own words.** Summaries, not copied abstracts or advisories; at most one short quote.
7. Respect feed limits in `config/sources.yaml` (NVD 5 req/30 s without a key; arXiv about 1 req/3 s).

## Setup (once)
```bash
pip install pyyaml                       # only dependency (jsonschema optional)
git clone --depth 1 https://github.com/CVEProject/cvelistV5 ~/data/cvelistV5   # optional, fastest CVE source
export NVD_API_KEY=... GITHUB_TOKEN=... S2_API_KEY=...                         # optional, raise rate limits
python scripts/build_index.py                       # shareable build -> build/kb.sqlite
# private build: export SVKB_PRIVATE_DIR=/path/to/private-overlay; add --include-internal
python tests/run_tests.py                            # offline self-test
```

## Daily loop
1. **Ingest and brief:** `python scripts/run_daily.py` (add `--include-internal` in a private build) → `build/DAILY_BRIEF.md`
   (new vuln and paper candidates with suggested tags and variant targets, feed status, gaps).
2. **Triage every candidate** in the brief (`kbq.py inbox`). Open its references, then either
   - promote: `kbq.py promote kb/_inbox/vulns/<id>.yaml --layer vmm --interface virtio-fs --assumption timing --boundary guest->host --root-cause toctou-race --products p1,p2 --confidence 0.8`
   - or reject: `kbq.py reject <file> --reason "not a sandbox boundary"`.
   Keep a candidate when it crosses a boundary in the taxonomy **or** affects a product in the KB **or** hits an interface a KB product exposes.
   Papers: `kbq.py promote kb/_inbox/works/<id>.yaml --layer ... --interface ... --kind paper --role attacks`.
3. **Variant analysis** for each promoted bug on a shared layer: `kbq.py variants <id> --write`.
   Hunts go to the private overlay when `SVKB_PRIVATE_DIR` is set (otherwise to git-ignored `kb/findings/`).
   For each hunt record, read the target's code/docs and decide whether the same assumption exists;
   fill `evidence`, move `state` (hypothesis → investigating → confirmed/rejected).
4. **Industry write-ups:** check the `industry_feeds` in `config/sources.yaml` with web tools; add relevant
   posts as `kb/_inbox/works/<slug>-<year>.yaml` (`kind: writeup`) and promote them.
5. **Rebuild and publish:** `python scripts/build_index.py && python scripts/validate.py`, commit public
   records on a branch and open a PR whose description is the triage summary (never a private brief).
6. **Weekly:** `kbq.py gaps` → pick one flagged interface and propose a focused research task.

## Classifying a bug (answer in order)
1. **Who is trusted?** → `layer` (the component whose invariant broke). TEEs are one layer, `tee`; add
   `tee_form` (enclave, secure-world, confidential-vm, coprocessor, accelerator) and `tee_impl`
   (e.g. intel-sgx, windows-vbs-enclave, arm-trustzone-a, intel-tdx, amd-sev-snp). Old layer names
   (vbs-enclave, confidential-vm, physical-attestation) are accepted and rewritten with a warning.
2. **What crossed?** → `interface` (the concrete channel: virtio-fs, mcp-protocol, config-file, …).
3. **What did the trusted side assume?** → `violated_assumption`:
   malformed data = shape · unexpected sequence = order · changed between check and use = timing ·
   wrong author = provenance · wrong owner = identity · filter missed a path = completeness ·
   state reused after clone/restore = uniqueness.
4. **Who attacked whom?** → `boundary` (e.g. `guest->host`, `agent->host-user`, `content->planner`).
5. `root_cause`, `cwe`, `discovery_method`, exploit status (KEV/EPSS are filled automatically).

Worked examples: `CVE-2026-77179` = vmm / virtio-fs / timing / guest->host;
`CVE-2025-54135` = os-process / config-file / provenance / agent->host-user;
`CVE-2025-2783` = browser / mojo-ipc / identity (handle confusion) / renderer->browser.

## Compartment model and severity (sub-skill)
For a compartment-relative view of the same bug, load `compartment/SKILL.md`: category (process, vm, tee,
language, intra), archetype (Contain, Shield, Intra), TEE form and reach, one of 33 classes in 8 families,
and a CBSS v0.2 vector and tier. It adds a labelled corpus of
772 public advisories (Xen, container runtimes, microVMs, Wasm, language sandboxes, AI-agent sandboxes,
and TEEs of every form) with retrieval over class definitions, records, papers and products:
`python compartment/scripts/ckb.py search|classify|score|show|matrix`, or the `compartment_*` MCP tools.
The two taxonomies complement each other: `violated_assumption` says what the trusted side assumed; the
compartment class says through which channel and with what authority the boundary failed.

## Expert skills (companion pack `sandbox-expert-skills`)
Load the domain skill for the target's compartment category, then the method skill for the step you are on.
TEEs are one category: load `tee-security` for any enclave, secure-world, confidential-VM or coprocessor target
and read the form reference it points to.

| Step or target | Skill |
|---|---|
| TEE of any form (SGX, Keystone, VBS enclave, TrustZone TA/TEE OS, VTL1, TDX, SEV-SNP, CCA, pKVM, Nitro, SEP, GPU CC) | `tee-security` |
| Hypervisor, VMM, virtual devices, microVM, unikernel guest | `vm-hypervisor-security` |
| Containers, namespaces, seccomp/Landlock, gVisor, AppContainer, runtimes | `process-container-sandbox-security` |
| Browser renderer/broker, Mojo IPC, site isolation, V8 sandbox | `browser-sandbox-security` |
| Wasm/WASI, eBPF verifier, JS engines | `language-runtime-sandbox-security` |
| MPK/PKU, CHERI, SFI/RLBox, in-enclave compartments | `intra-process-compartment-security` |
| AI agent tools, code interpreters, MCP servers | `ai-agent-sandbox-security` |
| Side channels, physical and fault attacks | `hardware-side-channel-fault` |
| Secure/measured boot, firmware, root of trust, attestation chain | `firmware-boot-attestation-chain` |
| Enumerate a boundary's inputs | `trust-boundary-interface-audit` |
| Fuzz a boundary | `boundary-fuzzing` |
| Model a protocol or state machine | `formal-modelling-for-boundaries` |
| Find variants of a confirmed bug | `variant-analysis` |
| Score and prioritise | `severity-triage-cbss` |
| Build a lab | `research-labs-emulation` |
| Add or change a class or label | `taxonomy-labelling-method` |
| Report and review a fix | `disclosure-patch-review` |
| Daily papers and advisories | `literature-monitoring` |
| Map what a platform runs on, rank layers by fan-in | `substrate-mapping-and-blast-radius` |
| Host-side helpers, egress proxies, credential brokers, metadata endpoints, in-guest agents | `out-of-sandbox-mediators` |
| Snapshot/clone uniqueness, pooled reuse, reset, rollback | `sandbox-lifecycle-and-pool-security` |
| Sandbox/session ids, routing, tenant separation in the control plane | `control-plane-tenancy-isolation` |
| One policy enforced by several backends | `multi-backend-sandbox-policy` |
| Review a design that runs untrusted code | `untrusted-code-hosting-design-review` |
| Publish lessons from internal work | `internal-to-public-generalization` (run `tools/leak_gate.py` before release) |

## Command reference (`python scripts/kbq.py …`, add `--json` for machine output)
| Need | Command |
|---|---|
| Find anything | `search "virtio-fs symlink" [--type vuln\|work\|product]` |
| One record + links | `show <CVE/INC/work/product id>` |
| Filter by tags | `list --type vuln --interface config-file --assumption provenance` |
| Attack surface of a target | `surface ms-aca-sandboxes` |
| Cross-product variants | `variants CVE-2026-77179 [--write]` or `variants --interface host-function --assumption shape` |
| Tools to hunt with | `tools --interface mmio-pio-dma --pluggable` |
| Under-studied areas | `gaps` |
| Triage | `inbox`, `promote <file> …`, `reject <file> --reason …` |
| Allowed tag values | `vocab [facet]` |

MCP clients can use the same commands through `scripts/mcp_server.py` (read tools always; write tools need
`SVKB_ALLOW_WRITE=1`).

## Private overlay (optional)
Keep anything non-public in a separate, access-controlled folder and point `SVKB_PRIVATE_DIR` at it:
`kb/products|vulns|works/*.yaml` (a record with a public id is a patch over it; always treated as
internal), `kb/findings/` (hunts) and `priorities.yaml` (`product-id: 1..5`, used by `variants` and
`gaps`). `SVKB_FOCUS_OWNERS="Acme"` adds a ranking bonus for products you own. Only builds run with
`--include-internal` read it.

## When answering a question
Search the KB first (`search`, `show`, `surface`), then the web for anything newer. Cite record ids and
their reference URLs; say when a fact is `unverified` or a record is a `stub`.

## Files
| Path | What |
|---|---|
| `reference/pattern.md` | The pattern, the 9 layers (one `tee` layer with form/implementation facets), what it predicts, sandbox classes, open research gaps |
| `reference/hunt-playbooks.md` | Per-layer enumerate / invariants / methods / tools / seed bugs |
| `reference/record-format.md` | YAML formats and id rules |
| `taxonomy/taxonomy.yaml` | Controlled vocabulary + keyword hints for auto-tagging |
| `config/sources.yaml` | Feeds, limits, arXiv/DBLP/Semantic Scholar queries, watch repos, industry feeds |
| `kb/` | Records: `products/` (with `identifiers` used to match advisories), `vulns/`, `works/`, `_inbox/`; `findings/` is git-ignored |
| `scripts/` | `ingest.py`, `run_daily.py`, `kbq.py`, `build_index.py`, `validate.py`, `mcp_server.py` |
| `compartment/` | Compartment model sub-skill: taxonomy, CBSS scorer, labelled corpus, labelling guide, harvesters, LLM jury labeller, RAG/graph/SFT/RAFT/eval exports, eval harness |
