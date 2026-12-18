# E2B Profile

- Profile revision: `3221e8ec21f093613d104d92c6149cbbcc03d755` (shallow clone).
- Isolation class: `sdk`. Load the [orchestration assurance skill](../.github/skills/sandbox-orchestration-assurance/SKILL.md).
- Role: client SDKs (JavaScript, Python), CLI, code-interpreter and desktop
  packages for E2B sandboxes. Enforcement happens in [e2b-runtime](e2b-runtime.md)
  or the hosted service, not here.

## Required Inputs

- [README.md](../../E2B/README.md), [CLAUDE.md](../../E2B/CLAUDE.md) (specs are
  synced, not hand-edited), [spec](../../E2B/spec). No SECURITY.md at this revision.

## Deciding Sources

| Area | Start here |
|---|---|
| JavaScript SDK | [packages/js-sdk](../../E2B/packages/js-sdk) |
| Python SDK | [packages/python-sdk](../../E2B/packages/python-sdk) |
| CLI | [packages/cli](../../E2B/packages/cli) |
| API and envd contracts | [spec](../../E2B/spec) |

## Attacker Tiers

Local user on the developer machine, sandboxed workload returning data to the
SDK, network attacker between SDK and API, application developer (trusted).

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| e2b-CRED-001 | P1 | API keys and access tokens are not written to logs, error messages or world-readable files by SDKs or CLI. | SDK config and CLI auth storage |
| e2b-TLS-001 | P1 | SDKs verify TLS by default and do not downgrade to HTTP for envd traffic unless explicitly configured. | SDK connection setup |
| e2b-OUT-001 | P1 | Data returned from a sandbox (filenames, command output, URLs) is not interpreted as code or paths on the client without validation. | file download and command APIs |
| e2b-SPEC-001 | P2 | Generated clients match the synced spec revision; client-side checks are not mistaken for server enforcement. | `spec`, generated code |

## Evidence Gaps

Server-side enforcement is out of this repository. Never test against the hosted
service; use a local e2b-runtime deployment in an approved lab.
