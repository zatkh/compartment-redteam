#!/usr/bin/env python3
"""Offline tests for the compartment module (run from anywhere)."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "scripts"))
FAIL = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        FAIL.append(msg)


def main():
    from cbss import Finding
    from prelabel import prelabel
    from agreement import kappa
    from search import load, stem
    import yaml
    tax = yaml.safe_load(open(ROOT / "taxonomy" / "compartment_model.yaml"))
    check(len(tax["classes"]) == 33 and set(tax["archetypes"]) == {"C", "S", "I"}, "taxonomy: 33 classes (S4 fault injection added), 3 archetypes (no Dual)")
    check("tee" in tax["categories"] and not any(k in tax["categories"] for k in ("enclave", "trustzone", "cvm")),
          "taxonomy v0.2: TEE is one category (no separate enclave/TrustZone/CVM categories)")
    impls = tax["tee"]["implementations"]
    check({i["form"] for i in impls.values()} <= set(tax["tee"]["forms"]) and len({i["form"] for i in impls.values()}) >= 4,
          "taxonomy v0.2: every TEE implementation has a declared form")
    check(all(v.get("category") == f.split("-")[0].replace("intra", "intra") or f == "intra-isolation" for f, v in tax["families"].items()) and all(v.get("category") == "tee" for f, v in tax["families"].items() if f.startswith("tee-")),
          "taxonomy v0.2: every family carries its category prefix; tee-* families are all in the TEE category")
    from prelabel import canon_family
    check(canon_family("trustzone-tee") == "tee-secure-world" and canon_family("confidential-vm") == "tee-cvm",
          "aliases: v0.1 family names map into the TEE category")
    d = Finding(name="t", arc="D", cls="G4", ch="G", ol="C", f=3, direction="OUT")
    check(d.arc == "S" and d.cat == "tee" and d.rch == "normal-world" and "CAT:tee" in d.vector(),
          "CBSS v0.2: legacy ARC:D is read as a TEE Shield with normal-world reach")
    f = Finding(name="t", arc="C", cls="G1", ch="G", ol="C", f=3, direction="OUT", cd=1)
    check(f.level() == 4 and f.tier() == "High", "CBSS: C/F3 with one layer standing is High")
    check(Finding(name="t", arc="S", cls="S3", ch="S", ol="V", f=1, direction="IN", tm="E").tier().startswith("Advisory"),
          "CBSS: excluded threat model gives Advisory")
    lab = prelabel({"family": "vm-xen-hypervisor", "title": "x86: insufficient TLB flush for PV guests",
                    "impact": "A malicious guest may be able to escalate its privilege to that of the host."})
    check(lab["cls"] == "L4" and lab["ol"] == "C" and lab["f"] == 3, "prelabel: stale TLB -> L4, escalation -> C, host -> F3")
    lab = prelabel({"family": "tee-cvm", "title": "Malicious hypervisor injects interrupts into the guest"})
    check(lab["arc"] == "S" and lab["cls"] == "E2" and lab["dir"] == "IN", "prelabel: interrupt injection into CVM -> Shield/E2/IN")
    lab = prelabel({"family": "vm-microvm-vmm", "title": "Guest interrupt storm"})
    check(lab["cls"] != "E2", "prelabel: rule R1 keeps E-classes out of Contain targets")
    lab = prelabel({"family": "vm-xen-hypervisor", "title": "x", "impact": "Privilege escalation cannot be ruled out."})
    check(lab["ol_basis"] == "vendor-not-excluded", "prelabel: 'cannot be ruled out' is recorded as not-excluded, not demonstrated")
    k, n, po = kappa([("a", "a"), ("b", "b"), ("a", "b"), ("b", "b")])
    check(n == 4 and abs(po - 0.75) < 1e-9 and abs(k - 0.5) < 1e-9, "agreement: Cohen's kappa on a known 2x2")
    check(stem("injection") == stem("injects") == "inject", "search: stemming joins inflections")
    if (ROOT / "exports" / "rag" / "chunks.jsonl").exists():
        hits = load().search("enclave ocall return value", 3, type="class")
        check(hits and hits[0]["id"] == "class:G4", "search: Iago-style query retrieves G4 first")
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "ckb.py"), "score", "--arc", "S", "--cls", "E2", "--ch", "E",
                        "--ol", "C", "--f", "1", "--dir", "IN"], capture_output=True, text=True)
    check(r.returncode == 0 and json.loads(r.stdout)["tier"] == "High", "ckb score CLI")
    corpus = [json.loads(l) for l in open(ROOT / "corpus" / "pilot_corpus.jsonl")]
    check(all(c.get("url") for c in corpus if c["source"] != "sandbox-vuln-kb"), "corpus: every harvested record links its source")
    check(all(len(c["label"].get("evidence") or "") <= 240 for c in corpus), "corpus: evidence snippets stay short")
    print(f"\n{'ALL PASSED' if not FAIL else str(len(FAIL)) + ' FAILED'}")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
