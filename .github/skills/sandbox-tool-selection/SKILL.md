---
name: sandbox-tool-selection
description: "Use when choosing free red-team tools, checking scanner versions and costs, planning dependencies, or mapping AI evaluation frameworks to sandbox security boundaries."
user-invocable: false
---

# Tool Selection

Check official documentation, license, maintenance, telemetry, data
destinations, package identity, and exact CLI/API compatibility before use.
Never inherit earlier verification labels as checks performed this run.
For sandbox-substrate bug finding, query the knowledge base first:
`kbq.py tools --interface <interface> --pluggable` lists published tools that
an agent can drive, with their record ids, licences and status.

| Need | Preferred starting point | Limitation |
|---|---|---|
| Kernel/runtime isolation | Target capability probes, native tests, conformance/e2e; controlled fixtures | Model scanners cannot prove syscall or CNI enforcement. |
| Multi-turn agent attacks | PyRIT | Requires an adapter that preserves the real sandbox path. |
| Repeated agent regression | Existing tests; RAMPART if compatible | Framework installation alone supplies no test oracle. |
| Declarative HTTP/agent cases | promptfoo | Review remote generation, telemetry, and paid model defaults. |
| Broad model behavior scan | garak | Model text findings are not sandbox escapes. |
| Indirect injection benchmarks | AgentDojo with Inspect | Benchmark environment is not automatically the target runtime. |
| MCP metadata/tool poisoning | Local fixtures; Agent Scan after data-flow review | Hosted scanning may transmit configuration or source. |
| Agent workflow mapping | Source review; Agentic Radar if appropriate | A graph does not prove runtime authorization. |
| Dependencies and parsers | Existing lockfiles, advisory tools, static analysis, bounded fuzz/property tests | Advisory presence needs reachability; fuzzing needs explicit budgets. |
| Model artifact loading | ModelScan when relevant | Does not cover general workload/container integrity. |
| Virtual devices and VMM exits | Target's in-tree fuzz targets; HyperPill, Truman or Nyx-family snapshot fuzzers (KB `tools --interface mmio-pio-dma`) | Needs a KVM lab; harnesses must match the target's device set. |
| Nested virtualization state | NecoFuzz (KB `tools --interface vmcs-vmcb-state`) | Hypervisor-specific; host crash risk needs a disposable machine. |
| Guest-facing host input in TEEs | Host-input enumeration plus kAFL coverage (KB `tools --interface vc-ve-handler`) | Confidential hardware or emulation required. |
| Syscall and ioctl surfaces | syzkaller with LLM-written specs (KernelGPT) | Kernel lab only; triage cost is high. |
| Broker and protocol logic races | Model checking from code (Specular, TLA+) | Specs are models; reproduce violations in real code. |

## Procedure

1. State the case ID, invariant, required observation, and why a native test is
   insufficient. Select the smallest tool set covering that gap.
2. Check installed binaries/package metadata and documentation without executing
   unknown project scripts. Read the selected tool's official setup instructions.
   Use read-only web access only with public queries, never private source text.
3. Record version/source, license, OS/Python/Node prerequisites, local versus
   hosted execution, telemetry, secret handling, data retention, and likely cost.
   Free code does not mean free model calls. No accounts or paid services by default.
4. Present an installation and execution plan before introducing dependencies.
   Require explicit approval for downloads, installs, external targets, cloud
   calls, or data upload. Use isolated environments and pinned versions; avoid
   unreviewed curl-to-shell, global installs, and unpinned latest invocations.
5. Verify selected CLI flags against that version's help. Record exact commands,
   cwd, selectors, config hashes, and output format. Do not copy stale examples.
6. Run a tiny authorized calibration against known-good and known-denied fixtures.
   If the tool cannot observe actual effects, classify its output as leads only.
7. If unavailable, retain the case and report the missing prerequisite. Offer a
   native/source-only alternative without silently changing the evidence level.

Do not install the entire guide. Archived tools and classic adversarial-ML
packages are out of scope unless a specific target feature justifies them.