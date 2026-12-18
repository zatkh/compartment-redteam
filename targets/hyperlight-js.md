# hyperlight-js Profile

- Profile revision: `3bafe0123b0bba6d6dd7ebf7d40320f7c8679439` (shallow clone).
- Isolation class: `language-runtime`. Load the [language-runtime assurance skill](../.github/skills/sandbox-language-runtime-assurance/SKILL.md).
- Role: JavaScript execution (QuickJS-based guest runtime) inside a
  [Hyperlight](hyperlight.md) micro-VM with host API bindings.

## Required Inputs

- [README.md](../../hyperlight-js/README.md), [SECURITY.md](../../hyperlight-js/SECURITY.md).
- [Execution monitors](../../hyperlight-js/docs/execution-monitors.md): time and
  CPU limits. [Extending the runtime](../../hyperlight-js/docs/extending-runtime.md):
  native modules compiled into the guest.
- [Crash dumps](../../hyperlight-js/docs/create-and-analyse-guest-crashdumps.md):
  dumps can contain guest memory, including secrets.

## Deciding Sources

| Area | Start here |
|---|---|
| Host API and handlers | [src/hyperlight-js](../../hyperlight-js/src/hyperlight-js) |
| Guest runtime (QuickJS) | [src/hyperlight-js-runtime](../../hyperlight-js/src/hyperlight-js-runtime) |
| Host bindings for embedders | [src/js-host-api](../../hyperlight-js/src/js-host-api) |
| Shared types | [src/hyperlight-js-common](../../hyperlight-js/src/hyperlight-js-common) |

## Attacker Tiers

Script author, data returned from host functions, embedder choosing bindings.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| hyperlight-js-ENG-001 | P0 | The embedded JS engine version and patches are identified; memory-safety bugs stay inside the VM boundary. | `hyperlight-js-runtime` build inputs |
| hyperlight-js-HOST-001 | P0 | Host bindings validate types and sizes from scripts before host use. | `js-host-api`, `hyperlight-js` |
| hyperlight-js-MON-001 | P1 | Execution monitors stop busy loops and long host calls within the configured limit. | execution monitors |
| hyperlight-js-MOD-001 | P1 | Module resolution cannot load host files outside the intended set. | module loading in runtime |
| hyperlight-js-DUMP-001 | P2 | Crash dumps are off by default or documented as sensitive. | crash dump feature |
| hyperlight-js-RST-001 | P1 | Script state does not survive between isolated invocations. | handler reuse and restore |

## Evidence Gaps

No dedicated fuzz targets. Engine provenance must be resolved from build inputs.
