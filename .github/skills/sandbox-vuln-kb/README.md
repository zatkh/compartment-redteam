# sandbox-vuln-kb

A drop-in skill + knowledge base for a sandbox red-teaming agent. It holds a public-source review of sandbox,
microVM, hypervisor, TEE, browser and AI-agent sandbox security (platform stack map + literature review,
26 Nov 2026) as structured, queryable records and keeps them current from public feeds every day.

**Public content only.** Every record is backed by a public source (docs, papers, advisories, repos).
Internal or confidential material belongs in a separate private overlay (see *Data handling*).

**What an agent gets**
- `SKILL.md` — when to use it, rules, the daily loop, how to classify a bug, command reference.
- A tagged knowledge base (`kb/`): products/platforms, vulnerabilities/incidents, papers/tools/attacks, hunts.
- One taxonomy (`taxonomy/taxonomy.yaml`) built on the untrusted → trusted pattern: layer, boundary,
  interface, violated assumption (shape / order / timing / provenance + identity / completeness / uniqueness),
  root cause, discovery method, isolation primitive.
- `kbq.py` — search, filter, attack surface, **cross-product variant analysis**, gaps, triage.
- `ingest.py` — daily deltas from the CVE List, NVD, OSV.dev, GitHub advisories, MSRC, CISA KEV, FIRST EPSS,
  arXiv, Semantic Scholar and DBLP into an inbox for triage.
- `mcp_server.py` — the same commands as MCP tools for any MCP-capable agent or IDE.
- `compartment/` — the compartment model and CBSS as a sub-skill, a labelled corpus of 772 public boundary
  advisories, harvesters for Xen, GitHub advisories, CVE List + CISA ADP, KEV, EPSS, Linux kernel CNA,
  Kubernetes, the TrustZone TEE dataset and the open cloud vulnerability DB, an LLM jury labeller, and
  exports for skills, RAG/graph retrieval, LoRA/RAFT fine-tuning and evaluation (`compartment/README.md`).

Python 3.10+ and PyYAML only. No database server: records are YAML in git; `build_index.py` compiles them into
one SQLite file with full-text search.

## Install into the repo
```
compartment-redteam/
  .github/skills/sandbox-vuln-kb/   <- this folder (or skills/sandbox-vuln-kb/, wherever the agent loads skills)
```
Then:
```bash
pip install pyyaml
python .github/skills/sandbox-vuln-kb/tests/run_tests.py                 # offline self-test
python .github/skills/sandbox-vuln-kb/scripts/build_index.py
python .github/skills/sandbox-vuln-kb/scripts/kbq.py variants CVE-2026-77179
```

## Wire it into the existing red-team agent
1. Point the agent at `SKILL.md` (skills folder or system prompt include).
2. Give it shell access to `scripts/kbq.py` — or register `scripts/mcp_server.py` as an MCP server:
   ```json
   {"servers": {"sandbox-vuln-kb": {"type": "stdio", "command": "python",
     "args": [".github/skills/sandbox-vuln-kb/scripts/mcp_server.py"], "env": {"SVKB_ALLOW_WRITE": "1"}}}}
   ```
3. Schedule `scripts/run_daily.py` (see `ci/`) and have the agent work through `build/DAILY_BRIEF.md`:
   triage → variants → PR.
4. Feed hunt records into the agent's existing tool runners (HyperPill, kAFL, Specular, etc.;
   `kbq.py tools --pluggable`). Hunts are written to the private overlay when one is configured.

## Data handling
- **Public core, private overlay.** This folder contains public facts only and can be shared. Keep anything
  else (internal platform details, target priorities, hunts, case numbers, internal links) in a separate
  access-controlled folder with the same `kb/` layout plus `priorities.yaml`, and set
  `SVKB_PRIVATE_DIR=/path/to/overlay`. An overlay record whose id exists publicly is a patch (its fields
  override the public ones; nested fields merge); every overlay record is treated as internal.
  `build_index.py` reads the overlay only with `--include-internal`; the default build excludes it (tested).
  `validate.py` fails if a public record is marked internal, links to a private URL pattern
  (`private_url_patterns` in `config/sources.yaml`) or references an id that exists only in the overlay.
  `kb/findings/` is git-ignored as a safety net.
- **Feed terms.** CVE List content is used under the CVE Program Terms of Use; the OpenAlex snapshot is CC0;
  Semantic Scholar datasets are ODC-BY. Check NVD, GitHub, MSRC, CISA and FIRST terms before redistributing
  raw feed data. Summaries in records should be in our own words.
- **Secrets.** API keys come from environment variables only (`NVD_API_KEY`, `GITHUB_TOKEN`, `S2_API_KEY`,
  `OPENALEX_API_KEY`); never commit them.

## Maintenance
| Task | How |
|---|---|
| Correct a seed record | edit its YAML, cite a public source, set `tags_source: curated` |
| Teach the matcher a new product | add `identifiers` (osv / github / cpe / msrc / keywords) to the product YAML |
| Add a tag value | edit `taxonomy/taxonomy.yaml` in a PR (keywords drive auto-suggestions) |
| Check quality | `python scripts/validate.py -v` (warns on auto tags, unverified facts, missing assumption tags) |

## Known limits
- Seed tags were inferred automatically and then hand-corrected for the key tools and bugs; most seed
  records still carry `tags_source: auto` and should be confirmed as they are touched.
- Where a vendor has not published how a platform is built, the record says "Not publicly documented"
  rather than guessing.
- Feed endpoints were checked on 26 Nov 2026 but the ingesters were exercised offline only (fixtures);
  run `ingest.py <source>` once per source and fix identifiers that return nothing.
- OSV `GIT` identifiers need a release tag (`version:`) before they are queried.
