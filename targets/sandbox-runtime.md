# sandbox-runtime Profile

- Profile revision: `3f0bad7345238f47736435e3f2b064399c1cad74` (shallow clone).
- Isolation class: `os-policy-sandbox`. Load the [process-isolation](../.github/skills/sandbox-process-isolation/SKILL.md)
  and [protocol assurance](../.github/skills/sandbox-protocol-assurance/SKILL.md) skills.
- Role: TypeScript library and CLI (`srt`) that confines agent and MCP processes
  with OS primitives (Seatbelt on macOS, bubblewrap plus seccomp on Linux,
  a dedicated local user plus WFP on Windows) and forces network traffic
  through local HTTP/SOCKS proxies with domain policy, TLS interception and
  credential handling.

## Required Inputs

- [README.md](../../sandbox-runtime/README.md). No SECURITY.md at this revision.
- [package.json](../../sandbox-runtime/package.json) for dependency pins.

## Deciding Sources

| Area | Start here |
|---|---|
| Configuration schema | [sandbox-config.ts](../../sandbox-runtime/src/sandbox/sandbox-config.ts), [sandbox-schemas.ts](../../sandbox-runtime/src/sandbox/sandbox-schemas.ts) |
| Orchestration | [sandbox-manager.ts](../../sandbox-runtime/src/sandbox/sandbox-manager.ts) |
| Linux confinement | [linux-sandbox-utils.ts](../../sandbox-runtime/src/sandbox/linux-sandbox-utils.ts), [generate-seccomp-filter.ts](../../sandbox-runtime/src/sandbox/generate-seccomp-filter.ts), [vendor/seccomp](../../sandbox-runtime/vendor/seccomp) |
| macOS confinement | [macos-sandbox-utils.ts](../../sandbox-runtime/src/sandbox/macos-sandbox-utils.ts) |
| Windows confinement | [windows-sandbox-utils.ts](../../sandbox-runtime/src/sandbox/windows-sandbox-utils.ts), [vendor/srt-win](../../sandbox-runtime/vendor/srt-win) |
| Domain and address policy | [domain-pattern.ts](../../sandbox-runtime/src/sandbox/domain-pattern.ts) (`matchesDomainPattern`), [address.ts](../../sandbox-runtime/src/sandbox/address.ts), [resolved-address-guard.ts](../../sandbox-runtime/src/sandbox/resolved-address-guard.ts) |
| Proxies | [http-proxy.ts](../../sandbox-runtime/src/sandbox/http-proxy.ts), [socks-proxy.ts](../../sandbox-runtime/src/sandbox/socks-proxy.ts), [mux-proxy.ts](../../sandbox-runtime/src/sandbox/mux-proxy.ts), [request-filter.ts](../../sandbox-runtime/src/sandbox/request-filter.ts) |
| TLS interception | [mitm-ca.ts](../../sandbox-runtime/src/sandbox/mitm-ca.ts), [mitm-leaf.ts](../../sandbox-runtime/src/sandbox/mitm-leaf.ts), [tls-terminate-proxy.ts](../../sandbox-runtime/src/sandbox/tls-terminate-proxy.ts) |
| Credential handling | [credential-*.ts](../../sandbox-runtime/src/sandbox), [body-substitution.ts](../../sandbox-runtime/src/sandbox/body-substitution.ts), [aws-sigv4.ts](../../sandbox-runtime/src/sandbox/aws-sigv4.ts) |
| File policy | [read-deny-glob.ts](../../sandbox-runtime/src/sandbox/read-deny-glob.ts), [path-entries.ts](../../sandbox-runtime/src/sandbox/path-entries.ts) |

## Attacker Tiers

Sandboxed process (an agent's shell command or MCP server), prompt-injected agent,
remote server responding through the proxy, local user, config author (trusted).

## Trust Assumptions to Verify

- Network policy is only as strong as forcing all traffic through the proxy on
  each OS; direct sockets, Unix sockets and DNS must be blocked separately.
- The interception CA private key and leaf keys must not be readable inside.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| sandbox-runtime-NET-001 | P0 | Direct TCP/UDP, raw IP, IPv6 and Unix-socket egress fail on each OS; only proxy traffic leaves. | per-OS utils, seccomp generation |
| sandbox-runtime-DOM-001 | P0 | Domain matching rejects suffix tricks, trailing dots, case, IDN, userinfo, IPv4-mapped IPv6 and zone IDs. | `matchesDomainPattern`, `address.ts` |
| sandbox-runtime-DNS-001 | P0 | Allowed names resolving to private, loopback or metadata addresses are blocked when policy requires. | `resolved-address-guard.ts` |
| sandbox-runtime-CA-001 | P0 | Interception keys are not readable by the sandboxed process. | `mitm-ca.ts`, file policy |
| sandbox-runtime-FS-001 | P0 | Deny-read globs cover symlinks, hard links and case variants on each OS. | `read-deny-glob.ts`, Seatbelt profile generation |
| sandbox-runtime-SBX-001 | P1 | Generated Seatbelt profiles escape paths correctly. | `macos-sandbox-utils.ts` |
| sandbox-runtime-WIN-001 | P1 | The Windows helper and dedicated user cannot be swapped or reused by another local user. | `windows-sandbox-utils.ts`, `vendor/srt-win` |
| sandbox-runtime-CRED-001 | P1 | Credential substitution only happens for the bound host and is not reflected to the sandbox. | credential and body substitution code |

## Native Tests

[test](../../sandbox-runtime/test) suites; check `package.json` scripts before running.

## Evidence Gaps

No security policy file. Each OS needs its own lab; Windows WFP rules need an
elevated, disposable machine.
