---
name: out-of-sandbox-mediators
user-invocable: false
description: >
  Hunt bugs in the services that sit OUTSIDE a sandbox but act on its behalf: file-sharing servers, socket and
  vsock relays, user-mode network stacks, egress proxies and domain allow-lists, TLS-interception CAs,
  credential injectors and brokers, cloud metadata and platform endpoints, and in-guest agents that take host
  commands. The VM or kernel boundary often holds while one of these helpers fails, and the helper usually runs
  with host privileges and holds secrets. Use it for any microVM, container or agent sandbox whose design keeps
  network, credentials or files outside the sandbox. Do NOT use it for device emulation inside the VMM
  (vm-hypervisor-security), for the sandbox's own syscall or namespace policy (process-container-sandbox-security)
  or for prompt-injection chains that stop at the planner (ai-agent-sandbox-security).
---

# Out-of-sandbox mediators

Authorised research only, on platforms you own or are permitted to test. No weaponised exploit code: race and
parser tests stay at the level of "which input, which harness, which oracle".

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `out-of-sandbox-mediators.internal.md` from it.

## 1. Scope and mental model

Modern sandboxes deliberately keep sensitive functions outside: Claude Code on the web keeps git credentials
and signing keys out of the sandbox and sends network traffic through a proxy outside it that enforces domain
rules [1]; the open-source sandbox-runtime uses OS sandboxing plus proxy-based network filtering [2]; Codex cloud
warns that agent internet access adds prompt-injection and exfiltration risk and recommends allowing only the
domains and HTTP methods needed [3]; GitHub's cloud agent has a configurable firewall for domains and URLs [4].
That design is right, and it moves the crown jewels into the mediator. Every mediator is a **trusted component
that parses untrusted guest input** (Chromium's Rule of 2 warns against untrustworthy input, unsafe language
and high privilege together [5]).

| Model field | Value |
|---|---|
| Category | the category of the sandbox the mediator serves (`vm` for a microVM helper, `process` for a container proxy) |
| Archetype | `C` Contain (the guest is untrusted); flips to `S` when the guest is a TEE form (see 2.8) |
| Direction | `DEP` (the mediator acts for the guest) and `OUT`; `LAT` when one mediator serves many sandboxes |
| Dominant classes | `A1` confused deputy, `G2` reference provenance (paths, sockets), `O1` TOCTOU, `G1` shape (protocol parsing), `P1` incomplete mediation (allow-list bypass), `A2` over-privileged mediator, `A4` lateral through a shared service, `S2` channels created by enforcement (DNS, error codes, drop timing) |

## 2. Attack surface map

| Mediator | Untrusted input | Classes | Public example |
|---|---|---|---|
| 2.1 File-sharing server (virtio-fs, 9p) | paths, file handles, renames, symlinks | `G2`, `O1` | CVE-2026-77179: a virtio-fs host server followed symlinks when reopening a file from a stored path; a guest could escape the workspace and read or modify host files as the VMM user (Critical) [6] |
| 2.2 Socket and vsock relays | socket paths, names, connection requests | `O1`, `G2`, `A1` | CVE-2026-79994: a guest-to-host Unix socket relay checked the path, then reconnected by name; a symlink swap reached arbitrary host sockets (High) [6] |
| 2.3 User-mode network stack | raw guest packets, protocol "helpers" | `G1` | libslirp `tcp_emu` heap overflows: CVE-2019-6778 [7], CVE-2020-7039 [8]; alternatives with their own parsers: passt/pasta [9], gvisor-tap-vsock [10] |
| 2.4 Egress proxy and allow-list | CONNECT target, SNI, `Host`, IP literals, DNS, redirects | `P1`, `S2` | Host-header confusion [11]; domain fronting through shared front ends [12]; DNS as an application-layer channel, ATT&CK T1071.004 [13] |
| 2.5 TLS-interception CA | certificates presented to the guest | `A2`, `L4` | Name constraints limit what a CA can certify [14]; Docker rebuilt sandbox templates after an intermediate-CA compromise and noted that updating the CLI does not update existing sandboxes [6] |
| 2.6 Credential injection and brokers | destination, headers, placeholders | `A1` | credentials kept outside the sandbox [1]; test whether the guest can steer them (2.4 + checklist 7) |
| 2.7 Metadata and platform endpoints | HTTP from the guest, through proxies, after redirects | `A1` (SSRF, CWE-918 [15]) | 169.254.169.254 on AWS [16][17], Azure (only from within the VM, never leaves the host) [18] and Google Cloud [19]; Azure's 168.63.129.16 carries VM-agent, DNS, health-probe and DHCP traffic [20] |
| 2.8 In-guest agent | host commands (normal mode); guest replies (confidential mode) | `G3`, `A1`, `G4` | Kata's agent policy is Rego over the ttRPC API; the default policy is very permissive, and for non-confidential containers the host may modify the policy or replace the agent [21] |

## 3. Hunt checklist

1. **Inventory mediators.** For each layer in the stack map (substrate-mapping-and-blast-radius) list host
   processes that read guest-controlled bytes: owner, privileges, confinement, secrets held, sandboxes served.
2. **Name-based re-resolution (2.1, 2.2).** Find every place a helper validates a path or name and later uses it
   again by name (reopen, reconnect, re-stat). Confirm with an authorised race harness that swaps an
   intermediate directory for a symlink between check and use; the fix pattern is fd-relative resolution that
   refuses to leave the shared root. Hand off to trust-boundary-interface-audit (`O1`, `G2`).
3. **Protocol helpers (2.3).** List protocol emulation features in the network stack; disable those not needed;
   fuzz the rest (boundary-fuzzing).
4. **Egress parser differential (2.4).** Build a matrix where CONNECT target, TLS SNI, HTTP `Host`, the resolved
   IP and the final redirect target disagree. Include IP literals and alternate encodings, IPv6, trailing dots,
   case, IDN, non-HTTP protocols and UDP. Oracle: the connection reaches a host outside the allow-list.
5. **Allowed domains that host user content.** CDNs, code hosts, paste sites and shared front ends on the
   allow-list are exfiltration and fronting routes [12]; so is any allowed resolver (DNS channel [13]).
6. **Per-sandbox identity at the mediator.** How does the proxy or broker know which sandbox is calling
   (source IP, network namespace, token)? Test spoofing from a second sandbox and identity reuse after a
   sandbox is recycled (`A4`, `LAT`; with sandbox-lifecycle-and-pool-security).
7. **Credential steering (2.6).** Can the guest make the broker attach a credential to an attacker-chosen
   destination, an allowed host that reflects headers, or a redirect target? Can placeholders be echoed back?
8. **Interception CA (2.5).** Where is the CA key, is it per sandbox or shared, is it name-constrained [14], and
   how is a rotated or revoked trust store pushed to existing sandboxes [6]?
9. **Metadata and platform endpoints (2.7).** From inside, try every address form and the DNS name, directly and
   through the proxy and redirects. Confirm whether the sandbox can obtain the host's identity or a token. AWS
   IMDSv2 requires a PUT to obtain a session token [16][17]; that limits some SSRF, not a guest with code
   execution.
10. **In-guest agent (2.8).** List agent API calls, who may call them, and the policy in force. In a TEE form the
    host is untrusted: check that the policy is not the permissive default [21] (hand off to tee-security).
11. **Score the mediator itself.** What does compromising it yield (host user, other sandboxes, secrets)? That
    sets `OL`, `F` and `CD` for every bug found in it.

## 4. Tools and harnesses

| Tool | Use | Source |
|---|---|---|
| sandbox-runtime (`srt`) | reference proxy-based egress filter to compare behaviour against | [2] |
| passt/pasta, gvisor-tap-vsock | alternative user-mode network stacks; diff behaviour against slirp | [9][10] |
| OWASP WSTG host-header tests | starting corpus for `Host` confusion | [11] |
| Boundary fuzzers | protocol and path fuzzing of helpers | see boundary-fuzzing |

## 5. Severity notes (CBSS v0.2)

- `CAT` is the sandbox's category (`vm` for a microVM helper). `DIR:DEP` when the helper acts for the guest.
- `OL:C` when the guest gains code execution or file write as the helper's host user (2.1 example). `OL:A`
  for reading host files, secrets or another sandbox's traffic.
- `F` follows the helper's fan-in: a per-sandbox helper is `F:1`; a proxy or broker shared by all sandboxes on
  a host is `F:3`; a platform CA or token service is `F:4`.
- `CD` counts what still confines the helper (unprivileged user, namespaces, seccomp). A helper running as root
  with no confinement gives `CD:0`.
- An allow-list bypass that only reaches public internet is `P1` with `OL:P` unless secrets travel with it.

## 6. Public case studies

1. Docker Sandboxes CVE-2026-77179, virtio-fs host server symlink escape [6].
2. Docker Sandboxes CVE-2026-79994, socket relay check-then-reconnect by name [6].
3. libslirp `tcp_emu` heap overflows CVE-2019-6778 and CVE-2020-7039 [7][8].
4. Docker Sandboxes CA-compromise response: template rebuild, existing sandboxes must be recreated [6].
5. Kata agent policy: permissive default; non-confidential host can replace the agent [21].
6. Domain fronting (Fifield et al.) as the canonical allow-list bypass through shared front ends [12].

## 7. Hand-offs

- Race and provenance analysis: **trust-boundary-interface-audit**; fuzzing helpers: **boundary-fuzzing**.
- Recycled sandboxes and identity reuse: **sandbox-lifecycle-and-pool-security**.
- Agent-level exfiltration chains: **ai-agent-sandbox-security**; confidential-mode agents: **tee-security**.
- Fan-in and `F`: **substrate-mapping-and-blast-radius**; scoring: **severity-triage-cbss**.

## 8. Sources

1. Anthropic, Claude Code sandboxing: https://www.anthropic.com/engineering/claude-code-sandboxing
2. sandbox-runtime: https://github.com/anthropic-experimental/sandbox-runtime
3. Codex cloud internet access: https://developers.openai.com/codex/cloud/internet-access
4. GitHub, customising the agent firewall: https://docs.github.com/api/article/body?pathname=/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall
5. Chromium, The Rule of 2: https://chromium.googlesource.com/chromium/src/+/main/docs/security/rule-of-2.md
6. Docker security announcements: https://docs.docker.com/security/security-announcements/
7. SUSE, CVE-2019-6778: https://www.suse.com/security/cve/CVE-2019-6778.html
8. SUSE, CVE-2020-7039: https://www.suse.com/security/cve/CVE-2020-7039.html
9. passt: https://passt.top/passt/about/
10. gvisor-tap-vsock: https://github.com/containers/gvisor-tap-vsock
11. OWASP WSTG, Host header injection: https://owasp.github.io/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/17-Host_Header_Injection
12. Fifield et al., domain fronting: https://www.bamsoftware.com/papers/fronting/
13. MITRE ATT&CK T1071.004 DNS: https://attack.mitre.org/techniques/T1071/004/
14. RFC 5280 (name constraints): https://www.rfc-editor.org/rfc/rfc5280
15. CWE-918 SSRF: https://cwe.mitre.org/data/definitions/918.html
16. AWS, IMDSv2 defence in depth: https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/
17. AWS, configuring the instance metadata service: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
18. Azure Instance Metadata Service: https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service
19. Google Cloud metadata server: https://cloud.google.com/compute/docs/metadata/overview
20. Azure IP address 168.63.129.16: https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16
21. Kata agent policy: https://github.com/kata-containers/kata-containers/blob/main/docs/how-to/how-to-use-the-kata-agent-policy.md
