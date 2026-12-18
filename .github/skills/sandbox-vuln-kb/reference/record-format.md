# Record format

All records are YAML, one file per record, validated by `scripts/validate.py` against `schema/*.schema.json`; every tag must exist in `taxonomy/taxonomy.yaml` (`kbq.py vocab`).

| Folder | Record | Id rule |
|---|---|---|
| `kb/products/` | product, platform, substrate, component | lowercase slug (`firecracker-microvm-firecracker`, `ms-aca-sandboxes`) |
| `kb/vulns/` | vulnerability or incident | CVE id if one exists; else GHSA/OSV/vendor id; else `INC-<year>-<slug>`. Other ids go in `aliases` |
| `kb/works/` | paper, system, tool, benchmark, attack write-up, guidance | `<title-slug>-<year>` |
| `kb/findings/` | hunt hypothesis or finding — **embargoed; lives only in the private overlay** | `HUNT-YYYYMMDD-<target>-<seed>` / `FIND-…` |
| `kb/_inbox/{vulns,works}/` | feed candidates awaiting triage | same as target folder |

Status: `stub` (mentioned, not researched) → `candidate` (from a feed) → `curated` (tags confirmed) → `disputed` / `withdrawn`.
`tags_source`: `auto` (keyword inference), `agent` (confirmed by the agent), `curated` (confirmed by a person). `unverified: true` whenever a fact has a single or weak source.

## Vulnerability (OSV-compatible core + pattern tags)
```yaml
id: CVE-2026-77179
aliases: [CVE-2026-79994]
type: vuln
status: curated
date: Sep 2026
title: Docker Sandboxes virtio-fs symlink TOCTOU
summary: Host-side virtio-fs sharing follows a guest-swapped symlink between check and use.
products: [docker-sandboxes]
affected: [{package: {ecosystem: ..., name: ...}, ranges: [...]}]   # from OSV/GHSA when available
boundary: [guest->host]
layer: [vmm]
interface: [virtio-fs]
violated_assumption: [timing]
root_cause: [toctou-race, path-symlink]
discovery_method: [manual-review]
cwe: [CWE-367]
cvss: {version: "3.1", score: 9.0, vector: "..."}
exploit: {status: poc-public, kev: false, epss: 0.004, epss_percentile: 0.6}
references: [https://docs.docker.com/security/security-announcements/]
related_works: []
variant_of: []
tags_source: agent
tag_confidence: 0.8
sources: [https://example.org/advisory]
```

## Product
```yaml
id: e2b
type: product
kind: industry-hosted     # platform | backend | substrate | component | industry-hosted | industry-local
name: E2B
owner: E2B
internal: false           # true only in the private overlay; excluded from shareable builds
primitive: [P3]
layer: [vmm]
attack_surface: [virtio-device, vsock-guest-agent, vmm-api, egress-proxy, snapshot-restore]
priority: 1               # optional, set in the private overlay's priorities.yaml (1 = highest blast radius)
isolation: {unit: ..., mechanism: ..., hypervisor: ...}
identifiers:              # used by the ingesters to link advisories
  osv: [{ecosystem: Go, name: github.com/...}]
  github: [owner/repo]
  cpe: []
  msrc: []
  keywords: [e2b]
```

## Work (paper / tool / attack / benchmark)
```yaml
id: hyperpill-2024
type: work
kind: tool                # paper | system | tool | benchmark | attack | writeup | guidance
role: finds-bugs          # isolates | defends | attacks | evaluates | finds-bugs | surveys
title: HyperPill
year: 2024
venue: USENIX Security
doi: ...                  # or arxiv: 2409.xxxxx / s2_id
layer: [hypervisor, vmm]
interface: [mmio-pio-dma, hypercall, msr]
discovery_method: [snapshot-fuzzing]
code: {repos: [HexHive/HyperPill], license: [MIT], project_status: [active]}
agent_pluggable: "yes"    # can the agent drive it directly?
summary: ...              # own words, no copied abstract
unique: ...
related_cves: []
```

## Finding / hunt (private overlay only)
```yaml
id: HUNT-20261126-example-vmm-cve-2026-77179
type: finding
state: hypothesis         # hypothesis | investigating | confirmed | reported | fixed | rejected
target: example-vmm
hypothesis: The target's virtio-fs backend may resolve guest paths non-atomically, like CVE-2026-77179.
inspired_by: [CVE-2026-77179]
interface: [virtio-fs]
violated_assumption: [timing]
tools: [hyperpill-2024]
evidence: ""              # code refs, repro steps, logs
disclosure_ref: ""      # vendor case / advisory id once reported
embargoed: true
```
