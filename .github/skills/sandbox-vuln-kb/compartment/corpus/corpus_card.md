# Corpus card: compartment pilot corpus (v0.2, 16 Dec 2026; TEE is one category with form and reach facets)

**What it is.** 772 public vulnerability records on compartment boundaries, each with a link to its public
source, a short evidence snippet, silver compartment labels (archetype, class, channel, outcome, fan-out,
direction and the other CBSS v0.2 fields, including category and, for TEEs, form and reach) and, for 50 records, signals from the CVE List (23 with a CVSS score, 26 with SSVC decision points, plus CWE).
File: `pilot_corpus.jsonl`, one JSON object per line.

## Sources (as harvested for the pilot)

| Source | Records | Text level | Access used | Notes |
|---|---|---|---|---|
| Xen Security Advisories (xenbits.xen.org/xsa) | 531 (XSA-1 to XSA-551; 20 numbers not listed) | Issue/Impact/Vulnerable-systems text for 372; title only for the rest | public web pages | vendor states attacker and target; no CVSS from the CNA |
| GitHub repository security advisories | 179 from 26 repositories | title + vendor severity | first listing page per repository (up to 10 newest) | runc, containerd, moby, BuildKit, Incus/LXC, Apple containerization, Kata, Firecracker, Hyperlight, Wasmtime, Wasmer, WasmEdge, vm2, bubblewrap, Flatpak, OP-TEE, Open Enclave, COCONUT-SVSM, Confidential Containers, Codex CLI, Cline, n8n, MCP servers, LangChain, Docker CLI |
| sandbox-vuln-kb curated records | 62 | curated summary | this package | 15 are stubs; 13 stubs carry hand-curated labels (`labels/curated_overrides.yaml`) |
| CVE List v5 records (CNA + CISA ADP Vulnrichment) | signals for 50 records | — | cveawg API | CVSS, SSVC decision points, CWE |

Duplicates marked with `duplicate_of`: 5 (same bug seen as a GitHub advisory and a curated CVE record).
Not boundary-relevant: 4. Both are excluded from rates.

## Labels
- `label.labeller` says who labelled: `prelabel-rules-v0.2` (silver), `kb-curated-tags+prelabel-rules-v0.2`
  (class from curated assumption tags), `curated-assistant` (hand-applied guide; confirm with humans).
- `label.ol_basis`: `impact` (vendor impact text), `title`, `vendor-not-excluded`, `class-prior`
  (no stated outcome; a prior from the class, review first), `boundary-default`, `curated`.
- `label.confidence`: heuristic 0.05–0.85 for routing to review, not a probability.
- Review sample: 80 records (`labels/review_sample_ids.json`), labelled by an AI reviewer who could see the rule
  labels (`labels/reviewer_b_labels.jsonl`). Not gold.

## Known biases
1. **Source mix.** Xen is 69% of records, so pooled rates mostly describe Xen. Report per group, never pooled.
2. **Recency.** GitHub listings give the newest ten advisories per repository; older ones need the API harvest.
3. **Disclosure channel.** Environment-control attacks on TEEs of every form (interrupts, exceptions, paging)
   are published mainly as papers and hardware-vendor bulletins, not project advisories; the pilot has them only
   through curated records. A zero in the E family elsewhere is expected by rule R1, but small counts for Shield
   reflect this channel bias too.
4. **CNA policy.** Xen issues an advisory for host DoS; many projects do not; the Linux kernel CNA assigns CVEs
   to most fixes. Compare rates within a source or normalise by a denominator.
5. **Title-only labels** (338 records) are weaker than advisory-text labels; filter with `text_level`.

## Licences and redistribution
The corpus stores facts (ids, titles, dates, severity), short evidence snippets and links. Full advisory text
is fetched into `../cache/` by `harvest.py` and is git-ignored. CISA Vulnrichment data is public; GitHub
Advisory Database content is CC-BY-4.0; check each source's terms before redistributing full text. No
non-public or confidential material is included.

## Intended use
Retrieval context for agents, a labelled seed for review, an evaluation set once two humans have labelled it,
and (after adjudication) supervised examples for a labeller. Not for measuring prevalence until the
de-duplicated, gold-labelled study corpus exists.
