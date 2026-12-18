# hyperlight-sandbox Profile

- Profile revision: `e38f49d149111f66ee2265c6d6c216fab62d018c` (shallow clone).
- Isolation class: `language-runtime`. Load the [language-runtime](../.github/skills/sandbox-language-runtime-assurance/SKILL.md)
  and [process-isolation](../.github/skills/sandbox-process-isolation/SKILL.md) skills
  (for file and network capability checks).
- Role: agent-facing sandbox API over Hyperlight with Wasm and JavaScript
  backends, capability-based files (`/input` read-only, `/output` writable),
  domain and HTTP-verb allowlists, and host tools.

## Required Inputs

- [README.md](../../hyperlight-sandbox/README.md) and [SECURITY.md](../../hyperlight-sandbox/SECURITY.md).
- [Overview slides](../../hyperlight-sandbox/docs/end-user-overview-slides.md).
- [Cargo.toml](../../hyperlight-sandbox/Cargo.toml): pins `hyperlight-wasm` 0.15.0
  and `hyperlight-host` 0.17.0 at this revision; resolve `wasmtime-wasi-http`
  and `cap-std` from the lockfile.

## Deciding Sources

| Area | Start here |
|---|---|
| Core sandbox API, tools, allowlists | [src/hyperlight_sandbox](../../hyperlight-sandbox/src/hyperlight_sandbox) |
| Wasm backend | [src/wasm_sandbox](../../hyperlight-sandbox/src/wasm_sandbox) |
| JavaScript backend | [src/javascript_sandbox](../../hyperlight-sandbox/src/javascript_sandbox) |
| Language SDKs | [src/sdk](../../hyperlight-sandbox/src/sdk) |

## Attacker Tiers

Model-generated or untrusted code running in the sandbox, prompt-injected agent
choosing tool arguments, remote server returning data, embedder (trusted).

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| hyperlight-sandbox-FS-001 | P0 | `/input` stays read-only and `/output` writes cannot escape via `..`, symlinks or absolute paths. | file capability code |
| hyperlight-sandbox-NET-001 | P0 | Domain matching is exact: no suffix, case, trailing-dot, userinfo or IP-literal bypass; redirects re-checked. | `allow_domain` matching and HTTP client |
| hyperlight-sandbox-VERB-001 | P1 | Methods outside the allowed verb list are rejected for every allowed domain. | HTTP verb enforcement |
| hyperlight-sandbox-DNS-001 | P1 | Resolved addresses for allowed names cannot be private, loopback or metadata unless intended. | resolver and connect path |
| hyperlight-sandbox-TOOL-001 | P0 | Tools are callable only when registered on that sandbox; arguments are validated before tool code runs. | tool registry and dispatch |
| hyperlight-sandbox-RST-001 | P1 | Snapshot/restore does not carry files, allowlists or tool state between tenants. | snapshot usage |
| hyperlight-sandbox-BE-001 | P1 | Wasm and JS backends enforce the same capability model. | both backends |

## Evidence Gaps

No dedicated fuzz targets. Network cases need a controlled HTTP fixture in an approved lab.
