#!/usr/bin/env python3
"""Rule-based pre-labeller for the compartment model (CBSS v0.1).

Proposes archetype, class, channel, direction, outcome level, fan-out and the
other CBSS fields for one advisory, from its product family and its text
(title, and where available the vendor's Impact / Vulnerable-systems text).

It is a *first rater*, not ground truth: every label carries the rules that
fired, an evidence snippet and a confidence. Human raters (and the LLM labeller
in llm_label.py) review it; agreement is measured with agreement.py.

Usage as a library:
    from prelabel import prelabel
    lab = prelabel({"family": "vm-xen-hypervisor", "title": "...", "impact": "..."})
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cbss import Finding  # noqa: E402

# --------------------------------------------------------------------------- families
# arc: C Contain, S Shield, I Intra (v0.2: no Dual; TEE reach is a facet). dir: default attack direction.
# br: I instance/app, F framework/runtime/SDK, P platform, H hardware/firmware.
# cat: process | vm | tee | language | intra. TEE families also carry form and rch (reach).
FAMILIES = {
    "vm-xen-hypervisor":   dict(cat="vm", arc="C", dir="OUT", br="P", f=3, attacker="guest kernel"),
    "vm-xen-device-model": dict(cat="vm", arc="C", dir="OUT", br="P", f=3, attacker="guest kernel"),
    "vm-xen-pv-backend":   dict(cat="vm", arc="C", dir="OUT", br="P", f=3, attacker="guest kernel (frontend)"),
    "vm-xen-toolstack":    dict(cat="vm", arc="C", dir="DEP", br="P", f=3, attacker="guest kernel or guest-supplied config"),
    "vm-hypervisor":       dict(cat="vm", arc="C", dir="OUT", br="P", f=3, attacker="guest kernel"),
    "vm-microvm-vmm":      dict(cat="vm", arc="C", dir="OUT", br="P", f=3, attacker="guest kernel"),
    "vm-container":        dict(cat="vm", arc="C", dir="OUT", br="P", f=3, attacker="workload or pod spec"),
    "process-container-runtime": dict(cat="process", arc="C", dir="OUT", br="P", f=3, attacker="container process or image"),
    "process-namespace-sandbox": dict(cat="process", arc="C", dir="OUT", br="P", f=3, attacker="sandboxed app"),
    "process-browser-renderer":  dict(cat="process", arc="C", dir="OUT", br="P", f=3, attacker="web content", domain="browser"),
    "process-orchestrator":      dict(cat="process", arc="C", dir="OUT", br="P", f=4, attacker="tenant workload or API user", domain="cloud-multitenant"),
    "process-ai-agent-sandbox":  dict(cat="process", arc="C", dir="OUT", br="I", f=2, attacker="untrusted content or model output", domain="ai-agent"),
    "language-wasm-runtime":     dict(cat="language", arc="C", dir="OUT", br="F", f=2, attacker="guest module"),
    "language-sandbox":          dict(cat="language", arc="C", dir="OUT", br="F", f=3, attacker="sandboxed script"),
    # TEE: one category; implementations differ by form and security model (reach, root, untrusted set).
    "tee-enclave":       dict(cat="tee", form="enclave", rch="host-process", arc="S", dir="IN", br="H", f=3, attacker="untrusted OS/hypervisor"),
    "tee-enclave-sdk":   dict(cat="tee", form="enclave", rch="host-process", arc="S", dir="IN", br="F", f=1, attacker="untrusted host process/OS"),
    "tee-vbs-enclave":   dict(cat="tee", form="enclave", rch="host-process", arc="S", dir="IN", br="F", f=1, attacker="host process (VTL0)"),
    "tee-secure-world":  dict(cat="tee", form="secure-world", rch="normal-world", arc="S", dir="IN", br="P", f=3, attacker="normal-world OS or client app"),
    "tee-cvm":           dict(cat="tee", form="confidential-vm", rch="shared-only", arc="S", dir="IN", br="P", f=1, attacker="untrusted hypervisor/host"),
    "tee-cvm-paravisor": dict(cat="tee", form="confidential-vm", rch="shared-only", arc="S", dir="IN", br="P", f=1, attacker="untrusted hypervisor or lower VMPL/VTL"),
    "tee-attestation":   dict(cat="tee", form="any", rch="shared-only", arc="S", dir="IN", br="F", f=4, attacker="untrusted host or verifier input"),
    "intra-isolation":   dict(cat="intra", arc="I", dir="LAT", br="F", f=1, attacker="compromised component in the same address space"),
}
FAMILY_ALIASES = {
    "xen-hypervisor": "vm-xen-hypervisor", "xen-device-model": "vm-xen-device-model", "xen-pv-backend": "vm-xen-pv-backend",
    "xen-toolstack": "vm-xen-toolstack", "microvm-vmm": "vm-microvm-vmm", "container-runtime": "process-container-runtime",
    "namespace-sandbox": "process-namespace-sandbox", "browser-renderer": "process-browser-renderer",
    "orchestrator": "process-orchestrator", "ai-agent-sandbox": "process-ai-agent-sandbox", "wasm-runtime": "language-wasm-runtime",
    "sgx-enclave": "tee-enclave", "enclave-sdk": "tee-enclave-sdk", "vbs-enclave": "tee-vbs-enclave",
    "trustzone-tee": "tee-secure-world", "confidential-vm": "tee-cvm", "cvm-paravisor": "tee-cvm-paravisor",
    "cvm-attestation": "tee-attestation", "mpk-cheri-sfi": "intra-isolation", "library-sandbox": "intra-isolation",
}
ARC_ALIASES = {"D": "S"}
# Default fan-out when the TEE side acts against its host (DIR OUT/DEP), from the reach facet.
REACH_FANOUT = {"normal-world": 3, "host-process": 1, "shared-only": 1, "mailbox-only": 1}


def canon_family(fam: str) -> str:
    fam = FAMILY_ALIASES.get(fam, fam)
    if fam not in FAMILIES:
        raise KeyError(f"unknown family {fam!r}")
    return fam


# --------------------------------------------------------------------------- class rules
# Ordered: the first match becomes the primary class, later matches are secondary.
# Each rule: (class, channel, regex, archetypes it applies to or None for all)
I = re.IGNORECASE
RULES = [
    ("S1", "S", r"\bssbd\b|speculative store bypass|speculat|transient execution|side.?channel|spectre|meltdown|l1tf|\bmds\b|\btaa\b|srso|retbleed|branch (history|target|type)|\brsb\b|microarchitect|downfall|inception|\bgds\b|rfds|register file data sampling|cache timing", None),
    ("P5", "M", r"singlepass|cranelift|winch|miscompil|wrong (result|expansion)|nan-boxing|codegen|jit compiler", ("C",)),
    ("L1", "L", r"unverified content|does not verify|without verif|pinned digest|attestation|measured|measurement|signature forgery|unverified .*(librar|slice|image)|secure boot|verif(y|ication) bypass", None),
    ("L2", "L", r"snapshot|checkpoint|\brestore\b|\bclone\b|nonce reuse|uniqueness|live migration|save/restore|\bmigrat", None),
    ("L3", "L", r"metadata backup|fraudulent|rollback|anti-?rollback|\bseal|ta_ver|secure storage|ree-fs(?!.*double)", None),
    ("O1", "O", r"multiple read|double.?fetch|toctou|time.of.check|incautious about shared|re-?read|shared (memory|ring|page)s? .*(race|change|modif)|ns-mapped", None),
    ("L4", "L", r"clean ?up|cleaned|missed flush|deassign|quarantin|tlb flush|insufficient .*flush|previous owner|domain destruction|teardown|tear down|stale|leftover|after (being )?(freed|released|destroyed)|soft reset|not (properly )?revoked", None),
    ("O3", "O", r"context switch|leak(ing|s)? (host|hypervisor|xen|stack|kernel) (data|memory)|uninitiali[sz]ed|not (be )?(cleared|zeroed|scrubbed)|uncleared|padding|residual|registers? .*leak|leaks? .*register|pooled .*memory|stack contents", None),
    ("A4", "G", r"neighbo|cluster peer|xenstore.*other|cross-?tenant|other (customers?|tenants?)|tag poisoning|another (container|pod|tenant)", None),
    ("A3", "M", r"ptrace|setuid|setgid|inherit|process group|fchown|fchmod", None),
    ("A1", "G", r"symbolic link|arbitrary file|host devices|host's|on (the )?host|\bmounts?\b|/dev/|submodule|transport helper|search path|pygrub|bootloader|format probing|on behalf of|host-root command|label flows|arbitrary host file|symlink|path traversal|\.\./|masked path|procfs|/proc\b|bind-?mount|mount race|working directory|fd leak|leaked fds?|file descriptors?|files?/directories on the host|host path|prompt injection|tool poisoning|confused deputy", None),
    ("G5", "G", r"cross-origin|websocket hijack|answers a connection as another|exposed to (unprivileged|privilege)|permissions? checks?|write access to|lock open to abuse|permission check|privilege check|unauthori[sz]ed|authori[sz]ation|\bxsm\b|flask|so-only|not-logged-in|unauthenticated|missing access check|without .*permission|control socket|management api|caller (identity|check)", None),
    ("P4", "M", r"world-readable|/sys/fs|is writable|file permissions|features unintentionally exposed|unintentionally exposed|fallback|default (inheritable )?capabilit|writable /sys|misconfig|insecure default|permissive|generated policy|read.only .* (as )?writable|world-writable|allowlist allows", None),
    ("P1", "M", r"removes .*isolation|isolation|despite|secure mode|lockdown|bypass|incomplete|allow-?list|deny-?list|sanitiz|sanitis|not subject to .*policy|policy (validation|enforcement)|sandbox escape|escape the sandbox|unmediated|iommu|pass-?through|phantom function|\bdma\b|redaction", None),
    ("G4", "G", r"return value|\breply\b|ocall|iago|host-returned|returned by the host", None),
    ("E2", "E", r"interrupt|exception injection|#vc\b|#ve\b|\bnmi\b|signal injection", ("S",)),
    ("E4", "E", r"cpuid|\bmsrs?\b|acpi|\btsc\b|entropy|time source|host-provided", ("S",)),
    ("E3", "E", r"page fault|paging|nested page|\bept\b|\bnpt\b|translation|iotlb", ("S",)),
    ("O2", "O", r"memory discard|populate.on.demand|\bpod\b|special pages|physmap|\bgfns?\b|\bmfns?\b|grant|maptrack|foreign map|page (type|reference)|refcount|reference count|\bp2m\b|mapping|shared info page|ownership", None),
    ("G2", "G", r"untrusted pointer|pointer dereference|pagetable|page table|\bpte\b|linear page|superpage|handle|host (object|function|realm|promise)|this-receiver|symbol\.species|prototype|constructor|getcallsites|aggregateerror|require", None),
    ("O4", "O", r"ssrf|egress|exfiltrat|dns rebinding|outbound", None),
    ("S4", "S", r"undervolt|voltage (glitch|fault)|clock (glitch|fault)|fault injection|glitch(ing)? attack|rowhammer|row ?hammer|dram disturbance|bit ?flips? in (dram|memory)|plundervolt|clkscrew|voltpillager", None),
    ("S3", "S", r"arbitrary number|not free|no memory limit|resource leak|logging|infinite loop|high frequency|rate limit|not rate limited|exhaust|unbounded|not preemptible|long latency|livelock|starv|stall|\bhang|excessive|quota|memory leak|fuel|large number|flood|repeated|lock ?up|many ", None),
    ("G3", "G", r"ordering|freed|misplaced free|memory barrier|error (handling|path)|missing error check|\brace\b|race condition|use.after.free|\buaf\b|double.free|re-?entran|state machine|out.of.order|deadlock|concurren|lock(ing)? (order|issue)|continuation|preempt", None),
    ("G1", "G", r"exception|vmentry|\bvmx\b|\bsvm\b|vmcs|vmcb|nested|\bmsrs?\b|cpuid|xsave|\bfpu\b|avx|overrun|emulat|instruction|mmio|i/o port|out.of.bounds|\boob\b|overflow|underflow|bounds|length|integer|truncat|null|validat|malformed|crafted|pars(e|ing)|\bbug\b|assert|virtio|pci config|\bmsi\b|header|descriptor|index|off.by.one|missing check|inject|content-length", None),
]
RULES = [(c, ch, re.compile(rx, I), arcs) for c, ch, rx, arcs in RULES]

# Applied only when no rule above matched the mechanism text.
FALLBACK = [
    ("O3", "O", re.compile(r"information leak|\bleak", I)),
    ("G1", "G", re.compile(r"panic|\bdos\b|hypercall|sysenter|crash|input handling|corruption|broken check|mismatch|inverted|unsupported|calculation|instruction|vcvt", I)),
    ("G5", "G", re.compile(r"abuse|exposed|access permission|monitor console", I)),
    ("P5", "M", re.compile(r"elevation of privilege|privilege escalation", I)),
]
# Outcome prior per class, used only when no outcome is stated (ol_basis="class-prior").
CLASS_OL_PRIOR = {"A1": "A", "G2": "A", "P1": "P", "P4": "P", "L1": "P", "L2": "A", "L3": "A", "L4": "A",
                  "O1": "A", "O2": "A", "O3": "A", "O4": "A", "A3": "C", "A4": "A", "S1": "A", "S3": "V", "S4": "C",
                  "G3": "V", "G1": "V", "G5": "P", "P5": "C", "E2": "A", "E3": "A", "E4": "A", "G4": "A"}

# --------------------------------------------------------------------------- outcome rules
OL_RULES = [
    ("C", re.compile(r"privilege escalation|escalat|elevat|gain (host|root|full|control)|take (over|control)|code execution|\brce\b|arbitrary code|\bescape\b|breakout|guest-to-host|guest-root to host-root|host-root|execute .*on the host|command execution", I)),
    ("A", re.compile(r"infer (data|the contents)|gain insight|insight on|read data|able to read|arbitrary (read|write)|intercept|overrid|inject|smuggl|poison|ssrf|exfiltrat|nonce reuse|information leak|\bleaks?\b|disclos|read .*(memory|file|config)|access (to )?(memory|data)|\bexpos|corrupt|modif|overwrite|tamper|forg|private-key|key oracle|obtain|bind-mounts any host path|host file", I)),
    ("P", re.compile(r"should not be possible|unmitigated|not (be )?fully functional|unverified|does not verify|insecure|can signal|limited|partial|bounded|empty files|wrong result|integrity violations|policy (validation )?bypass|bypass", I)),
    ("V", re.compile(r"unable to operate|infinite loop|denial of service|\bdos\b|crash|\bhang|panic|lock ?up|livelock|starv|stall|\bbug\b|assert|exhaust|terminate|segfault", I)),
]
OL_ORDER = {"C": 3, "A": 2, "P": 1, "V": 0}
MAYBE = re.compile(r"cannot be ruled out|can't be ruled out|not be ruled out|cannot be excluded|can not be excluded|not be excluded|theoretical|possibly|cannot be fully excluded", I)
NONBOUNDARY = re.compile(r"\bxss\b|cross-site|csrf|sql injection|open redirect|regular expression denial|redos|typosquat|phishing|clickjack|log injection|email|oauth|session fixation|markdown render", I)


def _sentences(text):
    return [s for s in re.split(r"(?<=[.!?])\s+", text or "") if s.strip()]


def _outcome(text):
    """Return (stated_ol, possible_ol, evidence) from impact-like text."""
    stated, possible, ev = None, None, ""
    for s in _sentences(text):
        for ol, rx in OL_RULES:
            if rx.search(s):
                if MAYBE.search(s):
                    if possible is None or OL_ORDER[ol] > OL_ORDER[possible]:
                        possible = ol
                else:
                    if stated is None or OL_ORDER[ol] > OL_ORDER[stated]:
                        stated, ev = ol, s
    return stated, possible, ev


def _fanout(text, fam, ol, direction=None):
    t = text.lower()
    prof = FAMILIES[fam]
    if prof["cat"] == "tee" and direction in ("OUT", "DEP") and not re.search(r"cross-?tenant|fleet|relying part", t):
        return REACH_FANOUT[prof["rch"]]
    if re.search(r"cross-?tenant|fleet|all customers|relying part|attestation", t):
        return 4
    if re.search(r"entire (host|system)|host-wide|whole (host|system)|the host\b|hypervisor|domain 0|\bdom0\b|all (guests|domains|containers|tas)|other (guests|domains|vms)|host (memory|kernel|root|process|file)|node-level|s-el1|secure world", t):
        return 3
    if re.search(r"backend (domain|linux)|driver domain|daemon|server|shared", t):
        return 2
    if re.search(r"crash (itself|its own)|only (the )?(guest|domain) itself|own (guest|domain|vm)", t):
        return 1
    return FAMILIES[fam]["f"]


def _direction(text, fam):
    t = text.lower()
    arc = FAMILIES[fam]["arc"]
    if re.search(r"other (guests?|domains?|vms?|tenants?|containers?|pods?|clients?)|cross-?tenant|each other|another (container|pod|tenant)|neighbo|cluster peer", t):
        return "LAT"
    if re.search(r"guest user|user ?mode|unprivileged (guest )?user|guest userspace|guest processes", t) and arc == "C":
        return "IN"
    if re.search(r"malicious backend|backends? (can|may) (attack|compromise)|untrusted host|malicious host|hypervisor can|normal world|\bree\b|ns-mapped", t):
        return "IN"
    if re.search(r"pygrub|bootloader|toolstack|on behalf|label flows|host-root command|deputy|prompt injection|tool poisoning", t):
        return "DEP"
    return FAMILIES[fam]["dir"]


def _attacker_position(text, fam):
    t = text.lower()
    if re.search(r"malicious (image|config|repository|package|git|registry)|crafted (image|manifest|package|git)|pull(ing)? an image|open(s|ing)? a (malicious )?(project|repo|workspace)|user (must|needs to)|victim", t):
        return "U"
    if re.search(r"(malicious|compromised) (device model|stub domain|driver domain|backend|toolstack|qemu)|requires? (root|admin|privileged access)|privileged (host )?user|already (has|have)", t):
        return "X"
    return "B"


def prelabel(rec: dict) -> dict:
    """rec keys: family (required), title, impact, description, vulnerable (optional text)."""
    fam = canon_family(rec["family"])
    prof = FAMILIES[fam]
    title = rec.get("title") or ""
    impact = rec.get("impact") or ""
    desc = rec.get("description") or ""
    vuln = rec.get("vulnerable") or ""
    text_all = " ".join([title, desc, impact, vuln])
    mech_text = " ".join([title, desc])  # mechanism comes from title/description, not impact
    fired = []

    # boundary relevance
    relevant = not NONBOUNDARY.search(title)
    if not relevant:
        fired.append("non-boundary-keyword")

    # archetype and Kata/CoCo special cases
    arc = prof["arc"]
    cat, form, rch = prof["cat"], prof.get("form"), prof.get("rch")
    if fam == "vm-container" and re.search(r"confidential|untrusted host|agent-policy|coco|attestation|generated policy", text_all, I):
        # confidential containers are a TEE deployment: label with the TEE confidential-VM profile
        fam = "tee-cvm"; prof = FAMILIES[fam]
        arc, cat, form, rch = prof["arc"], prof["cat"], prof["form"], prof["rch"]
        fired.append("arc:shield-cue")

    # classes
    classes, chans = [], []
    for code, ch, rx, arcs in RULES:
        if arcs and arc not in arcs:
            continue
        if rx.search(mech_text) and code not in classes:
            classes.append(code)
            chans.append(ch)
    if not classes:
        for code, ch, rx in FALLBACK:
            if rx.search(mech_text):
                classes.append(code); chans.append(ch); fired.append("class-fallback")
                break
    if not classes:
        for code, ch, rx, arcs in RULES:  # fall back to impact text
            if arcs and arc not in arcs:
                continue
            if rx.search(impact) and code not in classes:
                classes.append(code)
                chans.append(ch)
        if classes:
            fired.append("class-from-impact")
    fired += ["cls:" + c for c in classes[:3]]

    # outcome
    ol, ol_possible, ev = _outcome(impact) if impact else (None, None, "")
    src = "impact"
    if ol is None:
        ol, ol_possible2, ev = _outcome(title)
        ol_possible = ol_possible or ol_possible2
        src = "title"
    if ol is None and ol_possible:
        ol, ol_possible, src = ol_possible, None, "vendor-not-excluded"
    if ol is None and classes:
        ol, src = CLASS_OL_PRIOR.get(classes[0]), "class-prior"
    fired.append("ol-from-" + src)

    direction = _direction(text_all, fam)
    if cat == "tee" and direction == "IN" and re.search(r"(ta|trusted app|enclave|secure world|tee)\b.{0,60}(write|map|access|corrupt)s? .{0,40}(kernel|normal.world|host) memory|boomerang", text_all, I):
        direction = "DEP"; fired.append("dir:tee-against-host")
    f = _fanout(text_all, fam, ol, direction)
    ap = _attacker_position(text_all, fam)
    tm = "I"
    if arc == "S" and ol == "V" and direction == "IN":
        tm = "E"; fired.append("tm:dos-out-of-model-for-tee")
    br = "H" if (classes and classes[0] == "S1") else prof["br"]
    ps = "P" if re.search(r"persist|surviv|rollback|firmware|secure storage|sealed|boot", text_all, I) else "T"
    cx = 1 if re.search(r"in combination with|chain(ed)? with|together with another", text_all, I) else 0

    conf = 0.35
    if src == "impact":
        conf += 0.25
    elif src == "vendor-not-excluded":
        conf += 0.1
    elif src == "class-prior":
        conf -= 0.1
    elif src == "title":
        conf += 0.1
    if classes:
        conf += 0.15 if len(classes) == 1 else 0.1
    if ol is None or not classes:
        conf -= 0.2
    if not relevant:
        conf -= 0.1
    conf = round(max(0.05, min(conf, 0.85)), 2)

    out = dict(
        cat=cat, form=form, rch=rch, domain=prof.get("domain", "general"),
        arc=arc, cls=classes[0] if classes else None, cls_secondary=classes[1:4], ch=chans[0] if chans else None,
        ol=ol, ol_possible=ol_possible if (ol_possible and (ol is None or OL_ORDER[ol_possible] > OL_ORDER[ol])) else None,
        f=f, dir=direction, cd=0, cx=cx, ap=ap, tm=tm, br=br, ps=ps, dt="N",
        boundary_relevant=relevant, evidence=(ev or title)[:240], rules_fired=fired, confidence=conf,
        ol_basis=src, labeller="prelabel-rules-v0.2",
    )
    if out["cls"] and out["ol"]:
        fd = Finding(name=rec.get("id", "?"), cat=cat, form=form or "", rch=rch or "", arc=arc, cls=out["cls"], ch=out["ch"], ol=ol, f=f,
                     direction=direction, cd=0, cx=cx, ap=ap, tm=tm, br=br, ps=ps, dt="N")
        out["cbss_vector"] = fd.vector()
        out["cbss_level"] = fd.level()
        out["cbss_tier"] = fd.tier()
    else:
        out["cbss_vector"] = None
        out["cbss_level"] = None
        out["cbss_tier"] = "Unscored (needs review)"
    return out


if __name__ == "__main__":
    import json
    demo = {"id": "XSA-449", "family": "vm-xen-hypervisor", "title": "pci: phantom functions assigned to incorrect contexts",
            "impact": "Under certain circumstances a malicious guest assigned a PCI device with phantom functions may be able to access memory from a previous owner of the device."}
    print(json.dumps(prelabel(demo), indent=2))
