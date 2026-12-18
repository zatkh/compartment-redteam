"""Compartment Breach Severity Score (CBSS) - reference implementation, draft v0.2.

Ordinal, promise-relative severity for vulnerabilities at compartment boundaries
(process/container sandboxes, VMs/microVMs/unikernels, TEEs in every form - enclaves,
secure worlds/TrustZone TAs, confidential VMs/realms, coprocessor and accelerator TEEs -
language runtimes such as Wasm, and intra-process compartments).
v0.2: TEE is one category (CAT=tee) with form (FORM) and reach (RCH) facets; the v0.1
'Dual' archetype is gone (ARC:D is read as ARC:S).

The tier is derived in two steps:
  1. Base level from the outcome reached (OL) and its fan-out (F) on the
     compartment graph (how many compartments' guarantees are voided).
  2. Whole-level reductions for remaining containment depth (CD), extra bugs
     needed (CX) and attacker positions beyond the compartment's own baseline
     adversary (AP). Findings the compartment's declared threat model excludes
     (TM=E) are reported as 'Advisory' instead of being given a tier.
Supplemental fields (breadth, persistence, detectability, model-gap flag) do
not change the tier; they order findings within a tier.

Weights are deliberately ordinal and uncalibrated (v0.2). See the research note
for the calibration plan.
"""
from __future__ import annotations
from dataclasses import dataclass, field

TIERS = {5: "Critical", 4: "High", 3: "Medium", 2: "Low", 1: "Informational"}

# Base level: outcome level x fan-out (F1..F4)
BASE = {
    "C": (4, 4, 5, 5),   # Control: run code / exercise authority as the target compartment or its monitor
    "A": (3, 4, 4, 5),   # Asset breach: read/modify protected assets (keys, policy state, evidence) without full control
    "P": (2, 2, 3, 3),   # Partial: bounded leak/corruption, or loss of one defence layer
    "V": (1, 1, 2, 2),   # Availability only
}
OL_NAMES = {"C": "control", "A": "asset breach", "P": "partial", "V": "availability"}
F_NAMES = {1: "one compartment", 2: "a group (tenant, app, shared-service clients)",
           3: "every compartment on the host/device", 4: "fleet or platform-wide"}
BREADTH = {"I": "instance/app", "F": "framework/SDK/runtime", "P": "platform (kernel/VMM/OS)", "H": "hardware/firmware"}
BREADTH_ORDER = {"I": 0, "F": 1, "P": 2, "H": 3}


@dataclass
class Finding:
    name: str
    arc: str          # C=Contain, S=Shield, I=Intra  (legacy D is mapped to S)
    cls: str          # primary violation class code(s), e.g. "G1", "E2", "A1+O2"
    ch: str           # channel: G=gate, O=shared object, E=environment, S=substrate, L=lifecycle
    ol: str           # C/A/P/V
    f: int            # 1..4
    direction: str    # OUT (escape to container/host), IN (into protected compartment), LAT, DEP (via deputy)
    cd: int = 0       # independent containment layers still standing after the exploit (0,1,2+)
    cx: int = 0       # additional undisclosed bugs needed (0,1+)
    ap: str = "B"     # B=baseline adversary for this compartment, X=needs extra foothold, U=needs victim/operator action
    tm: str = "I"     # I=in declared model, G=model silent (gap), E=explicitly excluded
    br: str = "I"     # breadth of affected deployments (I/F/P/H)
    ps: str = "T"     # T=transient, P=persistent (survives restart, sealed/snapshot state)
    dt: str = "N"     # Y=an existing monitor would observe it, N=silent
    cat: str = ""     # process | vm | tee | language | intra
    form: str = ""    # TEE form: enclave | secure-world | confidential-vm | coprocessor | accelerator | any
    rch: str = ""     # TEE reach: host-process | shared-only | normal-world | mailbox-only
    notes: str = ""
    sources: list = field(default_factory=list)

    def __post_init__(self):
        if self.arc == "D":          # v0.1 Dual -> Shield + normal-world reach
            self.arc = "S"
            self.cat = self.cat or "tee"
            self.rch = self.rch or "normal-world"
            self.form = self.form or "secure-world"

    def level(self) -> int | None:
        if self.tm == "E":
            return None
        lvl = BASE[self.ol][self.f - 1]
        lvl -= min(self.cd, 2)
        lvl -= 1 if self.cx >= 1 else 0
        lvl -= 1 if self.ap in ("X", "U") else 0
        return max(lvl, 1)

    def base_level(self) -> int:
        return BASE[self.ol][self.f - 1]

    def tier(self) -> str:
        lvl = self.level()
        return "Advisory (outside declared model)" if lvl is None else TIERS[lvl]

    def vector(self) -> str:
        v = (f"CBSS:0.2/CAT:{self.cat or '-'}/ARC:{self.arc}/CLS:{self.cls}/CH:{self.ch}/OL:{self.ol}/F:{self.f}/"
             f"DIR:{self.direction}/CD:{min(self.cd,2)}/CX:{min(self.cx,1)}/AP:{self.ap}/TM:{self.tm}/"
             f"BR:{self.br}/PS:{self.ps}/DT:{self.dt}")
        if self.cat == "tee":
            v += f"/FORM:{self.form or 'any'}/RCH:{self.rch or '-'}"
        return v

    def sort_key(self):
        lvl = self.level() or 0
        return (-lvl, -BREADTH_ORDER[self.br], 0 if self.ps == "P" else 1, 0 if self.tm == "G" else 1)


def score(findings):
    rows = []
    for fd in sorted(findings, key=lambda x: x.sort_key()):
        rows.append({
            "name": fd.name, "vector": fd.vector(), "base": fd.base_level(),
            "level": fd.level(), "tier": fd.tier(), "gap": fd.tm == "G",
        })
    return rows


if __name__ == "__main__":
    import json, sys
    from examples import EXAMPLES  # noqa: only for the standalone demo
    json.dump(score(EXAMPLES), sys.stdout, indent=2)
