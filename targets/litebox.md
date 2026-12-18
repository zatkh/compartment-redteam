# LiteBox Profile

- Profile revision: `9e8155fa4d831f4541a9ff006cf7ec37e7e199e5` (shallow clone).
- Isolation class: `library-os`. Load the [userspace-kernel assurance skill](../.github/skills/sandbox-userspace-kernel-assurance/SKILL.md).
- Role: sandboxing library OS connecting "North" shims (Linux, OP-TEE) to
  "South" platforms (Linux userland, Linux kernel, Windows userland, LVBS, SEV-SNP).

## Required Inputs

- [README.md](../../litebox/README.md): North/South model and supported
  scenarios (SEV-SNP, OP-TEE on Linux, LVBS). Confirm LVBS terminology from
  the repository rather than assuming an expansion.
- [SECURITY.md](../../litebox/SECURITY.md): standard Microsoft reporting; no
  separate threat model at this revision.

## Deciding Sources

| Area | Start here |
|---|---|
| Core library OS | [litebox](../../litebox/litebox) |
| North shims | [litebox_shim_linux](../../litebox/litebox_shim_linux), [litebox_shim_optee](../../litebox/litebox_shim_optee) |
| South platforms | [linux_userland](../../litebox/litebox_platform_linux_userland), [linux_kernel](../../litebox/litebox_platform_linux_kernel), [windows_userland](../../litebox/litebox_platform_windows_userland), [lvbs](../../litebox/litebox_platform_lvbs) |
| Syscall rewriting | [litebox_syscall_rewriter](../../litebox/litebox_syscall_rewriter), [litebox_packager](../../litebox/litebox_packager) |
| Runners | [linux_userland](../../litebox/litebox_runner_linux_userland), [linux_on_windows](../../litebox/litebox_runner_linux_on_windows_userland), [snp](../../litebox/litebox_runner_snp), [lvbs](../../litebox/litebox_runner_lvbs), [optee](../../litebox/litebox_runner_optee_on_linux_userland) |
| Tests | [dev_tests](../../litebox/dev_tests) |

## Attacker Tiers

Program running on the shim, author of the binary that is rewritten, network peer
of the embedded network stack, host platform (trusted in most modes).

## Trust Assumptions to Verify

- Which South platforms actually confine the program (for example a userland
  platform relies on the host process boundary) versus only translating calls.
- Whether binary rewriting is a security boundary or a compatibility mechanism.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| litebox-SHIM-001 | P0 | Shim handlers validate guest pointers, lengths and flags before calling the platform. | `litebox_shim_linux` |
| litebox-RW-001 | P0 | Code paths the rewriter misses (JIT, generated code, unusual encodings) cannot issue raw host syscalls in modes that rely on rewriting. | `litebox_syscall_rewriter` |
| litebox-FS-001 | P1 | File operations stay within the library OS's filesystem view. | core `fs` code |
| litebox-PLT-001 | P1 | Each South platform documents what it guarantees; userland platforms are not reported as hardware-isolated. | platform crates |
| litebox-NET-001 | P2 | Embedded network stack parsing is bounded. | network code |
| litebox-TEE-001 | P2 | SNP and OP-TEE paths keep their stated confidentiality properties. | `litebox_runner_snp`, OP-TEE crates |

## Evidence Gaps

No threat model. SNP, LVBS and OP-TEE need specialized hardware or emulators.
