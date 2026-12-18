#!/usr/bin/env python3
"""Normalise harvested public advisories into corpus records and pre-label them.

Inputs (written by harvest.py, git-ignored under compartment/cache/):
  cache/xsa_index.json         Xen advisory index (id, dates, CVEs, title)
  cache/xsa/<n>.txt            parsed Xen advisory sections (JSON)
  cache/gh_advisories.json     GitHub repository advisories (title, GHSA, severity)
  cache/cve/<CVE>.json         CVE List record extracts (CNA + CISA ADP metrics)
  ../kb/vulns/*.yaml           curated sandbox-vuln-kb records (seed)

Output: corpus/pilot_corpus.jsonl (one record per advisory). Text fields are
kept short (title + one short evidence snippet); the full text stays in the
local cache and is never redistributed.
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from prelabel import prelabel  # noqa: E402

ROOT = HERE.parent

GH_FAMILY = {
    "opencontainers/runc": "container-runtime", "containerd/containerd": "container-runtime",
    "moby/moby": "container-runtime", "moby/buildkit": "container-runtime", "containerd/nerdctl": "container-runtime",
    "containers/crun": "container-runtime", "lxc/incus": "container-runtime", "lxc/lxc": "container-runtime",
    "docker/cli": "container-runtime", "apple/containerization": "vm-container",
    "kata-containers/kata-containers": "vm-container", "firecracker-microvm/firecracker": "microvm-vmm",
    "cloud-hypervisor/cloud-hypervisor": "microvm-vmm", "hyperlight-dev/hyperlight": "microvm-vmm",
    "microsoft/openvmm": "microvm-vmm", "bytecodealliance/wasmtime": "wasm-runtime",
    "wasmerio/wasmer": "wasm-runtime", "WasmEdge/WasmEdge": "wasm-runtime",
    "patriksimek/vm2": "language-sandbox", "containers/bubblewrap": "namespace-sandbox",
    "flatpak/flatpak": "namespace-sandbox", "netblue30/firejail": "namespace-sandbox",
    "OP-TEE/optee_os": "tee-secure-world", "openenclave/openenclave": "tee-enclave-sdk",
    "coconut-svsm/svsm": "tee-cvm-paravisor", "confidential-containers/guest-components": "tee-attestation",
    "confidential-containers/trustee": "tee-attestation", "openai/codex": "ai-agent-sandbox",
    "cline/cline": "ai-agent-sandbox", "n8n-io/n8n": "ai-agent-sandbox",
    "modelcontextprotocol/servers": "ai-agent-sandbox", "langchain-ai/langchain": "ai-agent-sandbox",
    "kubernetes/kubernetes": "orchestrator",
}

KB_LAYER_FAMILY = [
    ("tee", None), ("vbs-enclave", None), ("confidential-vm", None), ("physical-attestation", None),
    ("hypervisor", "vm-hypervisor"), ("vmm", "vm-microvm-vmm"), ("browser", "process-browser-renderer"),
    ("language-runtime", "language-sandbox"), ("control-plane", "process-orchestrator"),
    ("agent-harness", "process-ai-agent-sandbox"), ("protocol-edge", "process-ai-agent-sandbox"),
    ("os-process", "process-container-runtime"),
]
# TEE records: one category; the family is chosen by form/implementation (KB tee_form, then text cues).
TEE_FORM_FAMILY = {"enclave": "tee-enclave", "secure-world": "tee-secure-world", "confidential-vm": "tee-cvm",
                   "coprocessor": "tee-cvm", "accelerator": "tee-cvm"}


def kb_family(d: dict) -> str:
    layers = d.get("layer") or []
    fam = next((f for key, f in KB_LAYER_FAMILY if key in layers), "process-container-runtime")
    if fam is not None:
        return fam
    t = " ".join(str(d.get(k) or "") for k in ("title", "summary", "product_text", "root_cause_text")).lower()
    impl = " ".join(d.get("tee_impl") or [])
    if "vbs" in impl or re.search(r"\bvbs\b|vtl1|secure kernel", t):
        return "tee-vbs-enclave"
    form = (d.get("tee_form") or [None])[0]
    if form in TEE_FORM_FAMILY and not re.search(r"attestation|quote|verifier|collateral", t):
        return TEE_FORM_FAMILY[form]
    if re.search(r"trustzone|op-tee|optee|trusted app|\bta\b|secure world|qsee|trusty|kinibi", t):
        return "tee-secure-world"
    if re.search(r"attestation|quote|verifier|collateral", t) and "attestation" in t:
        return "tee-attestation"
    if re.search(r"paravisor|svsm|openhcl|vmpl", t):
        return "tee-cvm-paravisor"
    if re.search(r"\bsgx\b|enclave|keystone|gramine|occlum", t) and not re.search(r"\btdx\b|\bsev|\bsnp\b|\bcca\b|realm", t):
        return "tee-enclave"
    return "tee-cvm"


ASSUMPTION_CLASS = {"shape": "G1", "order": "G3", "timing": "O1", "provenance": "G2", "identity": "G5",
                    "completeness": "P1", "uniqueness": "L2"}
CLASS_CHANNEL = {"G": "G", "O": "O", "E": "E", "A": "G", "P": "M", "I": "G", "L": "L", "S": "S"}

MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def gh_date(published: str, indexed: str | None):
    """Turn GitHub's relative 'published' text into (iso_date, exact?)."""
    ref = dt.date.fromisoformat(indexed) if indexed else dt.date.today()
    p = published.strip()
    m = re.match(r"on (\w{3}) (\d+), (\d{4})", p)
    if m:
        return dt.date(int(m.group(3)), MONTHS[m.group(1)], int(m.group(2))).isoformat(), True
    m = re.match(r"on (\w{3}) (\d+)$", p)
    if m:
        mon, day = MONTHS[m.group(1)], int(m.group(2))
        year = ref.year if (mon, day) <= (ref.month, ref.day) else ref.year - 1
        return dt.date(year, mon, day).isoformat(), True
    delta = {"yesterday": 1, "last week": 7, "last month": 30, "last year": 365}.get(p)
    m = re.match(r"(\d+) (day|week|month|year)s? ago", p)
    if m:
        delta = int(m.group(1)) * {"day": 1, "week": 7, "month": 30, "year": 365}[m.group(2)]
    if delta is not None:
        return (ref - dt.timedelta(days=delta)).isoformat(), False
    return None, False


def xsa_family(title: str, desc: str) -> str:
    t = (title + " " + desc[:300]).lower()
    if title.lower().startswith("linux:") or re.search(r"netback|blkback|pciback|scsiback|netfront|blkfront|backend|frontend", t):
        return "xen-pv-backend"
    if re.search(r"qemu|device model|ioreq server", t):
        return "xen-device-model"
    if re.search(r"libxl|\bxl\b|xenstore|xenstored|pygrub|toolstack|libxc|xenconsoled|libfsimage|xenpaging", t):
        return "xen-toolstack"
    return "xen-hypervisor"


def cve_signals(cache: Path, cve: str):
    fn = cache / "cve" / f"{cve}.json"
    if not fn.exists():
        return None
    j = json.loads(fn.read_text())
    sig = {"cwe": j.get("cwe") or [], "cvss": None, "ssvc": None, "adp_cvss": None}
    for m in j.get("cna_metrics", []):
        for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            if k in m:
                sig["cvss"] = {"version": k, "score": m[k].get("baseScore"), "severity": m[k].get("baseSeverity"),
                               "vector": m[k].get("vectorString")}
                break
    for ad in j.get("adp", []):
        sig["cwe"] += ad.get("cwe") or []
        for m in ad.get("metrics", []):
            o = m.get("other", {})
            if o.get("type") == "ssvc":
                sig["ssvc"] = {list(d.keys())[0]: list(d.values())[0] for d in o.get("content", {}).get("options", [])}
            for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                if k in m and not sig["adp_cvss"]:
                    sig["adp_cvss"] = {"version": k, "score": m[k].get("baseScore"), "severity": m[k].get("baseSeverity"),
                                       "vector": m[k].get("vectorString"), "by": ad.get("title")}
    sig["cwe"] = sorted(set(sig["cwe"]))
    return sig


def build(cache: Path, kb_dir: Path):
    recs = []
    retrieved = dt.date.today().isoformat()
    # Xen advisories
    idx = json.loads((cache / "xsa_index.json").read_text())
    for r in idx:
        n = r["xsa"]
        det_fn = cache / "xsa" / f"{n}.txt"
        det = json.loads(det_fn.read_text()) if det_fn.exists() else {}
        desc, impact, vuln = det.get("ISSUE DESCRIPTION", ""), det.get("IMPACT", ""), det.get("VULNERABLE SYSTEMS", "")
        fam = xsa_family(r["title"], desc)
        rec = {"id": f"XSA-{n}", "source": "xen-xsa", "family": fam, "product": "Xen Project",
               "title": " ".join(r["title"].split()), "published": r["published"], "date_exact": True, "aliases": r["cves"],
               "url": f"https://xenbits.xen.org/xsa/advisory-{n}.html", "vendor_severity": None,
               "text_level": "advisory" if impact else "title", "retrieved": retrieved}
        lab = prelabel({"id": rec["id"], "family": fam, "title": r["title"], "description": desc,
                        "impact": impact, "vulnerable": vuln})
        rec["label"] = lab
        if r["cves"]:
            s = cve_signals(cache, r["cves"][0])
            if s:
                rec["signals"] = s
        recs.append(rec)
    # GitHub repository advisories
    for a in json.loads((cache / "gh_advisories.json").read_text()):
        fam = GH_FAMILY.get(a["repo"])
        if not fam:
            continue
        if a.get("date_exact"):  # REST API form (harvest.py ghsa)
            date, exact = a.get("published"), True
        else:                     # listing-page form (pilot)
            date, exact = gh_date(a["published"], a.get("indexed"))
        rec = {"id": a["ghsa"], "source": "github-advisory", "family": fam, "product": a["repo"],
               "title": a["title"], "published": date, "date_exact": exact, "aliases": [a["cve"]] if a.get("cve") else [],
               "url": f"https://github.com/{a['repo']}/security/advisories/{a['ghsa']}",
               "vendor_severity": a["severity"] or None, "text_level": "advisory" if a.get("description") else "title",
               "retrieved": retrieved}
        rec["label"] = prelabel({"id": a["ghsa"], "family": fam, "title": a["title"],
                                 "description": a.get("description", "")[:1500], "impact": a.get("description", "")})
        if a.get("cve"):
            s = cve_signals(cache, a["cve"])
            if s:
                rec["signals"] = s
        recs.append(rec)
    # Linux kernel CNA records on boundary paths (harvest.py kernel)
    kfn = cache / "kernel_boundary.json"
    if kfn.exists():
        for k in json.loads(kfn.read_text()):
            desc = k.get("description", "")
            title = desc.split("\n")[0][:200]
            rec = {"id": k["id"], "source": "linux-kernel-cna", "family": k["family"], "product": "Linux kernel",
                   "title": title, "published": None, "date_exact": False, "aliases": [],
                   "url": f"https://www.cve.org/CVERecord?id={k['id']}", "vendor_severity": None,
                   "text_level": "advisory", "retrieved": retrieved, "program_files": k.get("programFiles", [])[:10]}
            rec["label"] = prelabel({"id": k["id"], "family": k["family"], "title": title, "description": desc[:1500], "impact": desc})
            s = cve_signals(cache, k["id"])
            if s:
                rec["signals"] = s
            recs.append(rec)
    # Kubernetes official CVE feed (harvest.py k8s)
    k8 = cache / "k8s.json"
    if k8.exists():
        for k in json.loads(k8.read_text()):
            rec = {"id": k["id"], "source": "kubernetes-feed", "family": "orchestrator", "product": "Kubernetes",
                   "title": k["title"], "published": k.get("published"), "date_exact": True, "aliases": [],
                   "url": k.get("url"), "vendor_severity": None, "text_level": "advisory", "retrieved": retrieved}
            rec["label"] = prelabel({"id": k["id"], "family": "orchestrator", "title": k["title"],
                                     "description": k.get("text", "")[:1500], "impact": k.get("text", "")})
            recs.append(rec)
    # Curated sandbox-vuln-kb seed records (labels mapped from curated tags)
    try:
        import yaml
    except ImportError:
        yaml = None
    if yaml:
        for fn in sorted(glob.glob(str(kb_dir / "vulns" / "*.yaml"))):
            d = yaml.safe_load(open(fn))
            fam = kb_family(d)
            title = f"{d.get('product_text', '')}: {d.get('root_cause_text') or d.get('title')}"
            lab = prelabel({"id": d["id"], "family": fam, "title": title + ". " + (d.get("summary") or "")})
            ass = d.get("violated_assumption") or []
            bnd = (d.get("boundary") or [""])[0]
            if ass:
                cls = ASSUMPTION_CLASS[ass[0]]
                if "handle-leak" in (d.get("root_cause") or []) or bnd == "agent->host-user":
                    cls = "A1"
                if bnd == "sandbox->network":
                    cls = "O4"
                lab["cls_secondary"] = [c for c in [lab.get("cls")] + lab.get("cls_secondary", []) if c and c != cls][:3]
                lab["cls"], lab["ch"] = cls, CLASS_CHANNEL[cls[0]]
                lab["rules_fired"].append("cls-from-curated-assumption")
            lab["dir"] = {"container->host": "OUT", "guest->host": "OUT", "sandbox->runtime-host": "OUT",
                          "sandbox->network": "OUT", "agent->host-user": "DEP", "tenant->tenant": "LAT",
                          "server->client": "IN", "user->control-plane": "OUT"}.get(bnd, lab["dir"])
            if not lab.get("ol"):
                lab["ol"] = {"container->host": "C", "guest->host": "C", "sandbox->runtime-host": "C",
                             "agent->host-user": "C", "sandbox->network": "A", "tenant->tenant": "A",
                             "server->client": "A", "user->control-plane": "C"}.get(bnd)
                lab["ol_basis"] = "boundary-default"
            lab["labeller"] = "kb-curated-tags+prelabel-rules-v0.2"
            rec = {"id": d["id"], "source": "sandbox-vuln-kb", "family": fam, "product": d.get("product_text"),
                   "title": (f"{d.get('product_text')}: {d.get('root_cause_text') or d.get('title')} ({d.get('title')})"
                            if d.get("product_text") else (d.get("summary") or d.get("title") or d["id"])), "published": str(d.get("date")), "date_exact": False,
                   "aliases": [], "url": (d.get("references") or [None])[0], "vendor_severity": None,
                   "text_level": "summary", "retrieved": retrieved, "label": lab}
            if str(d["id"]).startswith("CVE-"):
                s = cve_signals(cache, d["id"])
                if s:
                    rec["signals"] = s
            recs.append(rec)
    # hand-curated overrides and duplicate marks
    ov_fn = ROOT / "labels" / "curated_overrides.yaml"
    if yaml and ov_fn.exists():
        ov = yaml.safe_load(open(ov_fn)) or {}
        for r in recs:
            o = ov.get(r["id"])
            if not o:
                continue
            o = dict(o)
            if "duplicate_of" in o:
                r["duplicate_of"] = o.pop("duplicate_of")
            if "title" in o:
                r["title"] = o.pop("title")
            if "family" in o:
                r["family"] = o.pop("family")
            if "unverified" in o:
                r["unverified"] = o.pop("unverified")
            if o:
                r["label"].update(o)
                r["label"]["labeller"] = "curated-assistant (labelling guide; confirm with human raters)"
                r["label"]["ol_basis"] = "curated"
                r["label"]["confidence"] = 0.8
    # canonical v0.2 families and category facets (TEE = one category; form and reach are facets)
    from prelabel import FAMILIES, canon_family
    for r in recs:
        r["family"] = canon_family(r["family"])
        prof, lab = FAMILIES[r["family"]], r["label"]
        if lab.get("arc") == "D":
            lab["arc"] = "S"
        if prof["cat"] != "tee" and lab.get("cat") == "tee":
            # e.g. Kata/CoCo records whose text shows a confidential-container (TEE) boundary
            r["family_v01"] = r["family"]
            r["family"] = TEE_FORM_FAMILY.get(lab.get("form") or "", "tee-cvm")
            prof = FAMILIES[r["family"]]
        if prof["cat"] == "tee":
            lab["cat"] = "tee"
            lab["form"], lab["rch"] = prof["form"], prof["rch"]
        else:
            lab["cat"], lab["form"], lab["rch"] = prof["cat"], None, None
        lab["domain"] = prof.get("domain", "general")
        r["category"] = lab["cat"]
    # recompute CBSS for any relabelled records
    from cbss import Finding
    for r in recs:
        lab = r["label"]
        if lab.get("cls") and lab.get("ol"):
            fd = Finding(name=r["id"], cat=lab.get("cat") or "", form=lab.get("form") or "", rch=lab.get("rch") or "",
                         arc=lab["arc"], cls=lab["cls"], ch=lab["ch"], ol=lab["ol"], f=lab["f"],
                         direction=lab["dir"], cd=lab["cd"], cx=lab["cx"], ap=lab["ap"], tm=lab["tm"],
                         br=lab["br"], ps=lab["ps"], dt=lab["dt"])
            lab["cbss_vector"], lab["cbss_level"], lab["cbss_tier"] = fd.vector(), fd.level(), fd.tier()
    return recs


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default=str(ROOT / "cache"))
    ap.add_argument("--kb", default=str(ROOT.parent / "kb"))
    ap.add_argument("--out", default=str(ROOT / "corpus" / "pilot_corpus.jsonl"))
    a = ap.parse_args()
    recs = build(Path(a.cache), Path(a.kb))
    with open(a.out, "w") as f:
        for r in recs:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"wrote {len(recs)} records to {a.out}")
