# Sandbox Target Catalog

Routing table for the campaign agent. Each row links a maintained profile. A
profile is a source-grounded starting map and a list of leads, not an audit
result. Historical checkout links below point to optional sibling repositories.
New scans use managed, git-ignored `checkouts/<id>/` directories and the upstream
mapping in [repositories.json](repositories.json). The baseline records the actual
directory; never assume a profile's old sibling path is the current checkout.

Revisions below are the HEAD each profile was written against. All checkouts
except OpenShell were shallow clones without submodules or LFS content. Record
the actual revision at every run; a changed HEAD requires re-validating every
cited symbol.

## Research Inputs

- [Cross-target architecture comparison](../research/architecture-comparison.md):
  isolation classes, shared engines, common trust boundaries and recurring risks.
- [Sandbox isolation landscape](../../AI_Sandbox_Isolation_Tools.md): wider
  taxonomy and upstream links. Revalidate dates and claims.
- [Sandbox vulnerability knowledge base](../.github/skills/sandbox-vuln-kb/SKILL.md):
  public CVEs, incidents, papers and bug-finding tools tagged by layer,
  interface and violated assumption. The KB product id column below is the
  argument for `kbq.py surface` and `kbq.py variants`.

## Targets

| Target | Isolation class | Class skill | Profile | Profile revision | KB product id |
|---|---|---|---|---|---|
| [OpenShell](../../OpenShell) | policy-platform | process-isolation, orchestration | [openshell.md](openshell.md) + [register](openshell-attack-vectors.md) | `9912d21d` | `nvidia-openshell` |
| [firecracker](../../firecracker) | vmm | vmm | [firecracker.md](firecracker.md) | `25c7a8a8` | `firecracker-microvm-firecracker` |
| [cloud-hypervisor](../../cloud-hypervisor) | vmm | vmm | [cloud-hypervisor.md](cloud-hypervisor.md) | `3b827506` | `cloud-hypervisor-cloud-hypervisor` |
| [libkrun](../../libkrun) | hypervisor-library | vmm | [libkrun.md](libkrun.md) | `6a8c3534` | `libkrun` |
| [microsandbox](../../microsandbox) | microvm-platform | vmm, orchestration | [microsandbox.md](microsandbox.md) | `60c69de8` | `microsandbox` |
| [hyperlight](../../hyperlight) | hypervisor-library | vmm, language-runtime | [hyperlight.md](hyperlight.md) | `73f8f3ef` | `hyperlight-dev-hyperlight` |
| [hyperlight-wasm](../../hyperlight-wasm) | language-runtime | language-runtime | [hyperlight-wasm.md](hyperlight-wasm.md) | `f9491827` | `hyperlight-dev-hyperlight-wasm` |
| [hyperlight-js](../../hyperlight-js) | language-runtime | language-runtime | [hyperlight-js.md](hyperlight-js.md) | `3bafe012` | `hyperlight-dev-hyperlight-js` |
| [hyperlight-sandbox](../../hyperlight-sandbox) | language-runtime | language-runtime, process-isolation | [hyperlight-sandbox.md](hyperlight-sandbox.md) | `e38f49d1` | `hyperlight-dev-hyperlight-sandbox` |
| [wasmtime](../../wasmtime) | language-runtime | language-runtime | [wasmtime.md](wasmtime.md) | `1bde3f94` | `wasmtime` |
| [gvisor](../../gvisor) | userspace-kernel | userspace-kernel | [gvisor.md](gvisor.md) | `254aeb36` | `gvisor` |
| [litebox](../../litebox) | library-os | userspace-kernel | [litebox.md](litebox.md) | `9e8155fa` | `microsoft-litebox` |
| [kata-containers](../../kata-containers) | vm-container-runtime | vmm, orchestration | [kata-containers.md](kata-containers.md) | `277e67e5` | `kata-containers-kata-containers` |
| [nsjail](../../nsjail) | process-jail | process-isolation | [nsjail.md](nsjail.md) | `4ff54a6e` | `nsjail` |
| [bubblewrap](../../bubblewrap) | process-jail | process-isolation | [bubblewrap.md](bubblewrap.md) | `0f8073dd` | `bubblewrap` |
| [sandbox-runtime](../../sandbox-runtime) | os-policy-sandbox | process-isolation | [sandbox-runtime.md](sandbox-runtime.md) | `3f0bad73` | `anthropic-sandbox-runtime` |
| [toolhive](../../toolhive) | mcp-gateway | orchestration | [toolhive.md](toolhive.md) | `5692011c` | `toolhive` |
| [agent-sandbox](../../agent-sandbox) | k8s-orchestrator | orchestration | [agent-sandbox.md](agent-sandbox.md) | `cd0761d5` | `kubernetes-sigs-agent-sandbox` |
| [OpenSandbox](../../OpenSandbox) | multi-backend-service | orchestration | [opensandbox.md](opensandbox.md) | `5ba04f92` | `alibaba-opensandbox` |
| [E2B](../../E2B) | sdk | orchestration | [e2b.md](e2b.md) | `3221e8ec` | `e2b` |
| [e2b-runtime](../../e2b-runtime) | cloud-runtime | orchestration, vmm | [e2b-runtime.md](e2b-runtime.md) | `7329799f` | `e2b-runtime` |

Class skill names map to `.github/skills/sandbox-<name>-assurance` (or
`sandbox-process-isolation`). Accept the class names above as campaign targets,
for example `vmm` selects firecracker and cloud-hypervisor.

## Candidate Targets (Not Checked Out)

Public repositories that the knowledge base links to many seed bugs or shared
layers, but that have no local checkout or profile yet. Cloning one needs the
user's approval; afterwards add it to the workspace file, this catalog and a
profile.

| Repository | KB product id | Why it matters |
|---|---|---|
| [microsoft/openvmm](https://github.com/microsoft/openvmm) | `microsoft-openvmm` | Rust VMM and OpenHCL paravisor; base of NVX; ships fuzz targets and an agent fuzzing skill |
| [microsoft/nvx](https://github.com/microsoft/nvx) | `microsoft-nvx` | OpenVMM-based microVM sandbox with snapshot restore and guest reseed |
| [microsoft/mxc](https://github.com/microsoft/mxc) | `microsoft-mxc` | Local agent containment SDK (AppContainer/WFP, bubblewrap, Seatbelt, VM backends); used by Copilot CLI, Codex CLI on Windows and OpenShell's MXC driver |
| [microsoft/wassette](https://github.com/microsoft/wassette) | `microsoft-wassette` | Wasm components as MCP tools on Wasmtime with per-component policy |
| [microsoft/hcsshim](https://github.com/microsoft/hcsshim) | `microsoft-hcsshim` | HCS utility VMs and Rego security policy for confidential containers |
| [opencontainers/runc](https://github.com/opencontainers/runc) | `runc` | Repeated container-escape TOCTOU bugs; default runtime under several targets |
| [NVIDIA/nvidia-container-toolkit](https://github.com/NVIDIA/nvidia-container-toolkit) | `nvidia-container-toolkit` | Hook-environment and mount TOCTOU escapes on GPU hosts |
| [openai/codex](https://github.com/openai/codex) | `openai-codex-cli` | Local agent sandbox with config-file and writable-root CVEs |
| [google-gemini/gemini-cli](https://github.com/google-gemini/gemini-cli) | `gemini-cli` | Local agent sandbox with allow-list and workspace-trust CVEs |

## Embedding Relationships

Resolve these from lockfiles at run time; never assume a sibling checkout is the
embedded version.

| Product | Embeds | Where to resolve |
|---|---|---|
| microsandbox | libkrun fork `msb_krun` | `microsandbox/Cargo.toml` pins `=0.1.40` at profile revision |
| e2b-runtime | Firecracker binary and `firecracker-go-sdk` | `packages/orchestrator/go.mod`; `FIRECRACKER_VERSION` in `.github/actions/build-sandbox-template/action.yml` |
| hyperlight-wasm, hyperlight-js, hyperlight-sandbox | hyperlight-host | each `Cargo.toml` (0.17.0 at profile revision) |
| hyperlight-wasm | wasmtime | `Cargo.lock` lists two wasmtime versions at profile revision; map each to host or guest |
| hyperlight-sandbox | hyperlight-wasm, wasmtime-wasi-http, cap-std | `Cargo.toml` and `Cargo.lock` |
| kata-containers | QEMU, Cloud Hypervisor, Firecracker, Dragonball, virtiofsd, guest kernel | `versions.yaml` |
| sandbox-runtime | bubblewrap (Linux), Seatbelt (macOS), vendored Windows helper | `src/sandbox/*-sandbox-utils.ts`, `vendor/` |
| agent-sandbox, OpenSandbox | gVisor or Kata through `runtimeClassName` | rendered pod specs and cluster configuration |
| OpenSandbox | agent-sandbox controller for FastSandbox | `docs/architecture/index.md` and Kubernetes integration |
| E2B | e2b-runtime API contracts | `spec/` (synced, not hand-edited) |

## Composition Rules

- Platform, SDK, policy layer and isolation engine are different roles. Verify
  the selected backend and deployed binary before assigning a guarantee.
- A finding in an engine applies to a product only with evidence that the
  product pins an affected version and reaches the affected code.
- Framework defaults, operator misconfiguration and implementation defects are
  separate finding classes.
- No runtime result, ranking or advisory applicability is established by this
  catalog.

## Adding Targets

For immediate use run `node compartment-redteam.mjs add owner/repo` followed by
`node compartment-redteam.mjs scan owner/repo`, or scan a GitHub URL directly.
No catalog edit, KB record or workspace edit is needed: new targets get a local
registration and per-run workspace, then the agent derives a provisional profile.
See [managed targets](../docs/managed-targets.md).

To promote a reviewed profile into the maintained catalog, add its catalog row,
upstream mapping in [repositories.json](repositories.json), profile, KB record
and optional sibling workspace entry. Run `validate` to check internal links,
repository mappings and maintained catalog coverage; sibling links are optional.
