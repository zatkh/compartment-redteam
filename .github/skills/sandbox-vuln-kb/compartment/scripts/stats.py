#!/usr/bin/env python3
"""Corpus statistics with uncertainty: class shares per family and archetype
(Wilson 95% intervals), CBSS tier vs vendor/CVSS severity, and the records
where CBSS and CVSS disagree by two or more bands.

    python stats.py corpus/pilot_corpus.jsonl [--evidence-only] [--json]

--evidence-only keeps records whose outcome comes from vendor text
(ol_basis in {impact, title, vendor-not-excluded}); class priors and
boundary defaults are excluded, so the shares are not driven by the rules'
own assumptions.
"""
from __future__ import annotations

import argparse
import json
import math
from collections import Counter, defaultdict

EVIDENCE = {"impact", "title", "vendor-not-excluded", "curated"}
# v0.2: groups follow the category (isolation mechanism). TEE is ONE group; its forms are reported as a breakdown.
CATEGORY_GROUP = {"vm": "VM / hypervisor / microVM", "process": "Process / container sandbox",
                  "language": "Language runtime (Wasm, JS, interpreters)", "tee": "TEE (all forms)", "intra": "Intra-process"}
DOMAIN_GROUP = {"ai-agent": "AI-agent sandbox (domain)", "browser": "Browser (domain)"}
TEE_FORM_GROUP = {"enclave": "TEE form: enclave", "secure-world": "TEE form: secure world",
                  "confidential-vm": "TEE form: confidential VM", "any": "TEE form: cross-form (attestation)"}


def group_of(r):
    lab = r.get("label", {})
    return CATEGORY_GROUP.get(lab.get("cat") or r.get("category"), "other")


CVSS_BAND = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "NONE": 1}
VENDOR_BAND = {"Critical": 5, "High": 4, "Moderate": 3, "Low": 2}


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, (c - r) / d), min(1.0, (c + r) / d))


def pct(k, n):
    lo, hi = wilson(k, n)
    return f"{100*k/n:.0f}% ({100*lo:.0f}–{100*hi:.0f})" if n else "–"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus")
    ap.add_argument("--evidence-only", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    R = [json.loads(l) for l in open(a.corpus)]
    R = [r for r in R if r["label"].get("boundary_relevant", True) and r["label"].get("cls") and not r.get("duplicate_of")]
    if a.evidence_only:
        R = [r for r in R if r["label"].get("ol_basis") in EVIDENCE]
    groups, sub = defaultdict(list), defaultdict(list)
    for r in R:
        groups[group_of(r)].append(r)
        lab = r["label"]
        if lab.get("cat") == "tee":
            sub[TEE_FORM_GROUP.get(lab.get("form") or "any", "TEE form: " + str(lab.get("form")))].append(r)
        if lab.get("domain") in DOMAIN_GROUP:
            sub[DOMAIN_GROUP[lab["domain"]]].append(r)
    fams = "GOEAPILS"
    out = {"n": len(R), "family_share": {}, "breakdown_share": {}, "tier_by_group": {}, "cbss_vs_cvss": [],
           "cbss_vs_vendor": Counter()}
    lines = [f"Records: {len(R)}{' (evidence-based outcomes only)' if a.evidence_only else ''}", "",
             "Groups are compartment categories (isolation mechanism). TEE is one category; its forms are a breakdown.", "",
             "| Category | n | " + " | ".join(fams) + " |", "|---|---|" + "---|" * len(fams)]
    for g, rs in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        n = len(rs)
        c = Counter(r["label"]["cls"][0] for r in rs)
        out["family_share"][g] = {f: {"k": c.get(f, 0), "n": n, "ci95": wilson(c.get(f, 0), n)} for f in fams}
        lines.append(f"| {g} | {n} | " + " | ".join(pct(c.get(f, 0), n) for f in fams) + " |")
    lines += ["", "Breakdowns (subsets of the rows above; small n, read the intervals):", "",
              "| Subset | n | " + " | ".join(fams) + " |", "|---|---|" + "---|" * len(fams)]
    for g, rs in sorted(sub.items()):
        n = len(rs)
        c = Counter(r["label"]["cls"][0] for r in rs)
        out["breakdown_share"][g] = {f: {"k": c.get(f, 0), "n": n, "ci95": wilson(c.get(f, 0), n)} for f in fams}
        lines.append(f"| {g} | {n} | " + " | ".join(pct(c.get(f, 0), n) for f in fams) + " |")
    lines += ["", "| Group | Critical | High | Medium | Low | Info | Advisory |", "|---|---|---|---|---|---|---|"]
    for g, rs in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        t = Counter(r["label"]["cbss_tier"].split(" ")[0] for r in rs)
        out["tier_by_group"][g] = dict(t)
        lines.append(f"| {g} | " + " | ".join(str(t.get(x, 0)) for x in ("Critical", "High", "Medium", "Low", "Informational", "Advisory")) + " |")
    # CBSS vs CVSS (CNA or CISA-ADP) and vs vendor severity
    for r in R:
        lv = r["label"].get("cbss_level")
        s = r.get("signals") or {}
        cv = s.get("cvss") or s.get("adp_cvss")
        if lv and cv and cv.get("severity"):
            out["cbss_vs_cvss"].append({"id": r["id"], "cbss": lv, "cvss_band": CVSS_BAND[cv["severity"].upper()],
                                        "cvss": cv.get("score"), "ssvc": s.get("ssvc"), "title": r["title"][:90]})
        if lv and r.get("vendor_severity"):
            out["cbss_vs_vendor"][(VENDOR_BAND[r["vendor_severity"]], lv)] += 1
    diffs = [d for d in out["cbss_vs_cvss"] if abs(d["cbss"] - d["cvss_band"]) >= 2]
    same = sum(1 for d in out["cbss_vs_cvss"] if d["cbss"] == d["cvss_band"])
    within1 = sum(1 for d in out["cbss_vs_cvss"] if abs(d["cbss"] - d["cvss_band"]) <= 1)
    n = len(out["cbss_vs_cvss"])
    lines += ["", f"CBSS vs CVSS bands (records with a CVSS score): n={n}, same band {same}, within one band {within1}, two or more apart {len(diffs)}"]
    for d in diffs:
        lines.append(f"  - {d['id']}: CBSS level {d['cbss']} vs CVSS {d['cvss']} — {d['title']}")
    vv = out["cbss_vs_vendor"]
    nv = sum(vv.values())
    if nv:
        same_v = sum(c for (v, l), c in vv.items() if v == l)
        higher = sum(c for (v, l), c in vv.items() if l > v)
        lower = sum(c for (v, l), c in vv.items() if l < v)
        lines.append(f"CBSS vs vendor severity (GitHub advisories): n={nv}, same {same_v}, CBSS higher {higher}, CBSS lower {lower}")
    out["cbss_vs_vendor"] = {f"{k[0]}->{k[1]}": v for k, v in vv.items()}
    print(json.dumps(out, indent=2, default=list) if a.json else "\n".join(lines))


if __name__ == "__main__":
    main()
