# bubblewrap Profile

- Profile revision: `0f8073dd9b547e15e8ec9451371f9729830b083d` (shallow clone).
- Isolation class: `process-jail`. Load the [process-isolation skill](../.github/skills/sandbox-process-isolation/SKILL.md).
- Role: unprivileged sandbox construction tool. Embedded by Flatpak and by
  [sandbox-runtime](sandbox-runtime.md) on Linux.

## Required Inputs

- [SECURITY.md](../../bubblewrap/SECURITY.md): bubblewrap is not a security
  boundary between the user and the OS, and sandbox strength is entirely
  determined by caller arguments. Classify caller-policy issues against the caller.
- [README.md](../../bubblewrap/README.md) and the [manual](../../bubblewrap/bwrap.xml).

## Deciding Sources

| Area | Start here |
|---|---|
| Argument parsing, namespaces, privilege handling, exec | [bubblewrap.c](../../bubblewrap/bubblewrap.c) |
| Bind mounts and remount flags | [bind-mount.c](../../bubblewrap/bind-mount.c) |
| Loopback network setup | [network.c](../../bubblewrap/network.c) |
| Path resolution helpers | [utils.c](../../bubblewrap/utils.c), [safe_openat.c](../../bubblewrap/safe_openat.c) |

## Attacker Tiers

Sandboxed process (primary), caller supplying arguments (trusted, may be another
tool such as sandbox-runtime), local user if a setuid build is installed.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| bubblewrap-MNT-001 | P0 | Read-only binds cannot be remounted writable from inside; propagation stays private. | `bind-mount.c` |
| bubblewrap-PATH-001 | P0 | Creating mount points and resolving destinations resists symlink races in caller-chosen directories. | `bubblewrap.c`, `safe_openat.c` |
| bubblewrap-PRIV-001 | P0 | `no_new_privs` and capability drops happen before exec; setuid binaries inside cannot regain privilege. | `bubblewrap.c` |
| bubblewrap-FD-001 | P1 | Descriptors passed with `--*-fd` options are the only extra descriptors; others are closed. | `bubblewrap.c` |
| bubblewrap-SECC-001 | P1 | Caller-provided seccomp programs are applied as given and in the documented order. | seccomp handling |
| bubblewrap-SUID-001 | P2 | Privileged (setuid) mode refuses dangerous options as documented. | privilege checks |

## Native Tests

[tests](../../bubblewrap/tests) with Meson integration ([meson.build](../../bubblewrap/meson.build));
read before running. Linux lab only.

## Evidence Gaps

Kernel and distribution policies (user namespace restrictions, AppArmor) change
results. Record them for each runtime case.
