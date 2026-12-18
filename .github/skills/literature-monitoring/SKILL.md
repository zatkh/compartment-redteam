---
name: literature-monitoring
user-invocable: false
description: >
  Daily monitoring of papers and advisories relevant to compartment boundaries, and their ingestion into the
  sandbox vulnerability KB: paper sources (dblp, Semantic Scholar Graph API, OpenAlex, arXiv API), vendor and
  project advisory feeds (Xen XSA, TF-A advisories, Intel PSIRT JSON, AMD and Arm security pages, GitHub
  advisories), vulnerability databases and exploitation signals (NVD CVE API 2.0, OSV, CISA KEV, EPSS);
  de-duplication, relevance scoring against the compartment model, inbox triage with `kbq.py
  promote/reject`, corpus refresh with the compartment harvesters, and a weekly digest format. Use it to run
  or improve the daily loop and to write the weekly digest. Do NOT use it to analyse one advisory in depth
  (use variant-analysis or severity-triage-cbss) or to report a bug (use disclosure-patch-review).
---

# Literature and advisory monitoring

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `literature-monitoring.internal.md` from it.

## 1. Scope and mental model

- **Goal**: every public item that changes what we know about a compartment boundary reaches the KB inbox
  within a day, is triaged within a week, and seeds variant hunts when relevant.
- **Pipeline** (already implemented in `sandbox-vuln-kb`):
  1. `python scripts/run_daily.py` runs `ingest.py all` (OSV, GHSA, NVD, CVE list, MSRC, KEV/EPSS, papers),
     validates, rebuilds the index and writes `build/DAILY_BRIEF.md` (new candidates with suggested tags,
     variant targets, feed status, gaps).
  2. The agent triages `kb/_inbox/` with `kbq.py promote` or `kbq.py reject`.
  3. `kbq.py variants <id> --write` for every promoted vuln on a shared layer.
  4. `compartment/scripts/harvest.py all` then `build_corpus.py` refresh the labelled corpus (XSA, GitHub
     advisories of watched repos, CVE records, KEV, EPSS, kernel CNA, Kubernetes).
- **Relevance is model-driven**: an item matters if it crosses a boundary in the taxonomy, affects a product
  in the KB, or hits an interface a KB product exposes (KB triage rule). The compartment model adds a second
  test: does it instantiate a class for a category where that class is rare in the corpus (`ckb.py matrix`)?
- **Ground rules**: feeds write only to `kb/_inbox/`; respect feed limits; never put private hunts, target
  names or internal identifiers into web or API queries (KB rule 3).

## 2. Where it applies (by compartment category)

| Category | Advisory feeds to watch | Paper signals | Public example of a feed item |
|---|---|---|---|
| process | GitHub advisories [6] for runtimes, sandboxes and agent repos (the KB harvester list includes runc, containerd, crun, gVisor, bubblewrap, flatpak, Kubernetes); NVD [7] | arXiv cs.CR/cs.OS container and sandbox queries [4] | runc GHSA-xr7r-f8xq-vfvv [13] |
| vm | Xen XSA index [9]; GitHub advisories [6] for Firecracker, Cloud Hypervisor, Kata (KB harvester list); NVD for QEMU and KVM [7] | dblp "hypervisor fuzzing" [1] | XSA-479 [14] |
| tee | Intel advisory JSON [10]; AMD product security [11]; Arm Product Security Center [12]; TF-A advisories [15]; GitHub advisories [6] for OP-TEE, Open Enclave, SVSM, CoCo trustee (KB harvester list) | arXiv TDX/SEV-SNP/attestation queries; S2 citations of anchor papers [2][4] | TF-A TFV list [15] |
| language | GitHub advisories [6] for Wasmtime, Wasmer, WasmEdge, vm2 (KB harvester list); NVD | dblp "WebAssembly sandbox" [1] | - |
| ai-agent domain | GitHub advisories [6] for agent and MCP repos in the KB harvester list | arXiv agent-isolation queries; S2 citations of agent-security anchors [2][4] | - |
| all | KEV [16] and EPSS [17] enrichment; OSV for package-level ranges [8] | - | - |

## 3. Hunt checklist (daily and weekly procedure)

### 3.1 Daily run

1. **Run** `python scripts/run_daily.py` (private build: `--include-internal`). Read the *Feed status*
   table first; a failed feed is a gap in today's coverage, so note it in the digest.
2. **Sources and their constraints**:

   | Source | What to pull | Constraints to respect |
   |---|---|---|
   | NVD CVE API 2.0 [7] | `lastModStartDate`/`lastModEndDate` deltas since the last cursor; `hasKev`, `kevStartDate`/`kevEndDate`; CWE, CVSS and SSVC fields | date ranges at most 120 consecutive days; page size max 2,000; NVD recommends date-range deltas for staying current [7]; KB config: 5 requests per 30 s without a key |
   | GitHub global advisories [6] | `published`/`updated`/`modified` date ranges, `cwes`, `epss_percentile` filters | `per_page` max 100; unauthenticated use works for public data [6] |
   | OSV [8] | `querybatch` for KB product packages; `vulns/{id}` | no API rate limit stated; 32 MiB response limit over HTTP/1.1 [8] |
   | Xen XSA [9] | index plus advisory text and patches | harvester falls back to the HTML index if the JSON schema drifts |
   | Intel PSIRT [10] | `INTEL-SA-*.JSON` with `.sha256` per advisory | verify the hash before parsing |
   | TF-A [15], AMD [11], Arm [12] | advisory and bulletin lists | no API: scrape politely or read by agent |
   | KEV [16], EPSS [17] | KEV JSON/CSV; EPSS daily CSV (bulk) and API (single lookups) | EPSS is daily; use the CSV for bulk enrichment (KB config) |
   | arXiv API [4] | narrow category + abstract queries, newest first | follow the arXiv API terms of use and acknowledgement request [4]; KB config: about one request per 3 s |
   | Semantic Scholar Graph API [2] | citations of anchor papers; `/paper/search/bulk` with year filters | `x-api-key` header if you have a key; relevance search returns at most 1,000 results; bulk search returns up to 1,000 per call with a continuation token; batch lookups up to 500 ids [2] |
   | dblp search API [1][18] | `publ` search by venue keywords | `h` capped at 1,000 hits, `f` for paging, `format=json` [18] |
   | OpenAlex [3] | works by concept/venue when S2 or dblp miss an item | disabled by default in `config/sources.yaml`; read the current access terms in the docs before enabling |

3. **De-duplicate** before triage:
   - Vulnerabilities: canonical id = CVE when present, others become aliases (`ingest.py` `_canonical_id`
     prefers CVE ids); alias GHSA, OSV, XSA, INTEL-SA, AMD-SB and TFV identifiers to it. If no CVE exists,
     keep the vendor id and add the CVE later.
   - Papers: DOI > arXiv id > Semantic Scholar paperId > normalised title (lower case, no punctuation,
     first 12 words). Merge arXiv versions and the later venue version into one work with both links; dblp
     lists CoRR and venue entries separately.
   - Within a day, merge items that share a fix commit or advisory URL.
4. **Score relevance** (0-12; keep the rubric stable so scores compare across weeks):

   | Signal | Points |
   |---|---|
   | matches a KB product identifier (`match_products`) | +3 |
   | names an interface in the KB vocabulary (`kbq.py vocab interface`) | +2 |
   | names a boundary of the model (guest->host, host->tee, renderer->browser, tenant->tenant, ...) | +2 |
   | contains a class cue (double fetch, TOCTOU, confused deputy, interrupt/#VC/#VE injection, attestation, snapshot, sealing, residue) | +2 |
   | names a TEE implementation from the YAML (`intel-tdx`, `amd-sev-snp`, `arm-cca`, ...) | +1 |
   | KEV listed | +2 |
   | EPSS percentile >= 0.9 | +1 |
   | clearly not a boundary (web UI bug with no path to host, supply-chain-only) | -4 |

   >= 6 triage today; 3-5 triage this week; < 3 reject with reason `below relevance threshold`.
   For each item scoring >= 6 run `ckb.py classify --family <f> --title ... --impact ...` and
   `ckb.py search "<summary>" --type record` to attach a silver class and two analogues.

### 3.2 Triage into the KB

5. **Promote** with confirmed tags only (values from `kbq.py vocab`):
   `kbq.py promote kb/_inbox/vulns/<id>.yaml --layer tee --interface vc-ve-handler --assumption provenance
   --boundary host->tee --root-cause logic --products <p1,p2> --confidence 0.8`. `promote` has no TEE facet
   flags: add `tee_form` and `tee_impl` to the inbox YAML before promoting (`validate.py` warns when a TEE
   record lacks `tee_form`).
6. **Papers**: `kbq.py promote kb/_inbox/works/<id>.yaml --layer ... --interface ... --kind paper --role
   attacks|defends|finds-bugs|evaluates|surveys`.
7. **Reject** with a reason that helps the next triager (`not a sandbox boundary`, `duplicate of <id>`,
   `below relevance threshold`).
8. **Seed hunts**: for each promoted vuln on a shared layer, `kbq.py variants <id> --write`; the hunts go
   to the private overlay when `SVKB_PRIVATE_DIR` is set.
9. **Write summaries in your own words**, at most one short quote per item (KB rule 6).
10. **Rebuild**: `python scripts/build_index.py && python scripts/validate.py`; public records go to a branch
    and a PR whose description is the triage summary (never a private brief).

### 3.3 Corpus refresh (weekly)

11. `python compartment/scripts/harvest.py all` (network), `python compartment/scripts/build_corpus.py`,
    `python compartment/scripts/stats.py corpus/pilot_corpus.jsonl --evidence-only`; label low-confidence
    rows with `llm_label.py` and queue them for review (taxonomy-labelling-method).

### 3.4 Weekly digest (format)

12. Write `build/WEEKLY_DIGEST_<yyyy-ww>.md` with this skeleton:

```markdown
# Compartment boundary digest, week <yyyy-ww>
Coverage: feeds OK <n>/<m>; failed: <list>. Items ingested <n>; promoted <n>; rejected <n>.

## Top items (score >= 8)
| Id | Category / family | Class (silver) | DIR | CBSS (if scored) | KEV / EPSS pct | One-line why it matters | Link |

## New papers
| Title | Venue / arXiv | Category | Class(es) | Role (attacks/defends/finds-bugs) | Tool released? | Link |

## Model signals
- Classes seen this week in categories where the corpus rarely shows them (from `ckb.py matrix`).
- Out-of-model reports (TM:E) and vendor scope statements.
- Incomplete fixes and regressions spotted (hand to variant-analysis).

## Hunts opened / closed
| Hunt id (private) | Seed | Target | State change |

## Feed and tooling issues
```

13. **Keep the public digest public**: hunt ids and targets go to the private copy only.

## 4. Tools and harnesses

| Tool | Link | Good for | Licence (if stated) |
|---|---|---|---|
| `run_daily.py`, `ingest.py`, `kbq.py` | sandbox-vuln-kb | daily ingest, brief, triage, variants | KB |
| `harvest.py`, `build_corpus.py`, `stats.py`, `llm_label.py` | sandbox-vuln-kb compartment module | corpus refresh and silver labels | KB |
| MCP `kb_inbox`, `kb_promote`, `kb_reject` | sandbox-vuln-kb `mcp_server.py` | the same triage from an MCP client (write tools need `SVKB_ALLOW_WRITE=1`) | KB |
| NVD CVE API 2.0 | [7] | CVE deltas, CVSS, CWE, KEV and SSVC fields | public API |
| GitHub global advisories REST API | [6] | advisories by date, CWE, EPSS | GitHub terms |
| OSV API | [8] | package and commit ranges | see site |
| dblp, Semantic Scholar, OpenAlex, arXiv APIs | [1][2][3][4] | paper discovery and citation graph | see each site |

## 5. Severity notes

- Ingest does not score. Score only items promoted and relevant (severity-triage-cbss); store vendor
  severity and CVSS vectors as given (CVSS v4.0 nomenclature [5]), labelled with their source.
- KEV and EPSS are prioritisation signals for published CVEs [16][17]; they enrich every vuln record
  (`ingest.py kev-epss`) but never change a CBSS tier.
- Watch for vendor scope statements (physical attacks, DoS) in advisories and papers; they set `TM` for the
  implementation (R5) and belong in the digest's model-signals section.

## 6. Public case studies (feed items that should score high)

1. Xen XSA-479, a hypervisor isolation fix that left guest-internal isolation incomplete [14].
2. runc GHSA-xr7r-f8xq-vfvv, container breakouts via leaked file descriptors [13].
3. incus GHSA-92jx-73cc-wf5v, incomplete fix disclosed as a new advisory [19].
4. Heckler and WeSee on arXiv, CVM event-injection attacks [20][21].
5. Battering RAM project page with vendor scope responses [22].
6. TF-A advisories list for EL3 firmware [15].

## 7. Hand-offs

- Promoted item with a clear root cause -> **variant-analysis**; needs a score -> **severity-triage-cbss**.
- Item needs classification review -> **taxonomy-labelling-method**.
- New tool released in a paper -> **boundary-fuzzing** or **formal-modelling-for-boundaries**; new lab setup ->
  **research-labs-emulation**.
- Domain triage -> **tee-security**, **vm-hypervisor-security**, **process-container-sandbox-security**,
  **browser-sandbox-security**, **language-runtime-sandbox-security**, **ai-agent-sandbox-security**,
  **hardware-side-channel-fault**, **firmware-boot-attestation-chain**.
- KB internals -> **sandbox-vuln-kb**, **compartment-attack-surface**; scheduling the loop is outside this
  pack (use the automation tooling of your environment).

## 8. Sources

1. dblp: https://dblp.org/
2. Semantic Scholar Academic Graph API: https://api.semanticscholar.org/api-docs/
3. OpenAlex documentation: https://docs.openalex.org/
4. arXiv API access: https://info.arxiv.org/help/api/index.html
5. CVSS v4.0 specification (for stored vectors): https://www.first.org/cvss/v4.0/specification-document
6. GitHub REST API, global security advisories: https://docs.github.com/en/rest/security-advisories/global-advisories
7. NVD CVE API 2.0: https://nvd.nist.gov/developers/vulnerabilities
8. OSV API: https://google.github.io/osv.dev/api/
9. Xen security advisories: https://xenbits.xen.org/xsa/
10. Intel security-center advisories: https://github.com/intel/security-center/tree/main/advisories
11. AMD product security: https://www.amd.com/en/resources/product-security.html
12. Arm Product Security Center: https://developer.arm.com/Arm%20Security%20Center
13. runc GHSA-xr7r-f8xq-vfvv: https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv
14. Xen XSA-479: https://xenbits.xen.org/xsa/advisory-479.html
15. TF-A security advisories: https://tf-a.docs.trustedfirmware.org/en/stable/security_advisories/index.html
16. CISA KEV catalogue: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
17. EPSS: https://www.first.org/epss/
18. dblp search API FAQ: https://dblp.org/faq/How+to+use+the+dblp+search+API
19. incus GHSA-92jx-73cc-wf5v: https://github.com/lxc/incus/security/advisories/GHSA-92jx-73cc-wf5v
20. Heckler: https://arxiv.org/abs/2404.03387
21. WeSee: https://arxiv.org/abs/2404.03526
22. Battering RAM: https://batteringram.eu/
