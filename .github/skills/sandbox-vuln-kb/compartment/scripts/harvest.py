#!/usr/bin/env python3
"""Harvest public, boundary-rich vulnerability sources into compartment/cache/.

Run where the network is available (CI runner or workstation). Standard library
only; respects each source's rate limits. Nothing here is redistributed: the
cache is git-ignored and build_corpus.py keeps only titles, short evidence
snippets and links in the shipped corpus.

    python harvest.py all                  # every connector below
    python harvest.py xsa --since 400      # one connector
    python harvest.py ghsa --repos opencontainers/runc,google/gvisor

Connectors (source -> cache file):
  xsa        Xen Security Advisories index + advisory text      -> xsa_index.json, xsa/<n>.txt
  ghsa       GitHub repository security advisories (REST API)   -> gh_advisories.json
  cve        CVE List v5 records incl. CISA ADP (Vulnrichment)  -> cve/<CVE>.json   (local clone of cvelistV5)
  kev        CISA Known Exploited Vulnerabilities               -> kev.json
  epss       FIRST EPSS daily scores                            -> epss.csv.gz
  kernel     Linux kernel CNA records touching KVM/virtio/vhost/Xen/CoCo paths -> kernel_boundary.json
  k8s        Kubernetes official CVE feed                       -> k8s.json
  tztee      TrustZone TEE dataset 2019-2024 (453 reports)       -> tztee/ (git clone)
  opencvdb   Wiz open cloud vulnerability database               -> opencvdb/ (git clone)
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CACHE = Path(os.environ.get("CKB_CACHE", ROOT / "cache"))
UA = {"User-Agent": "sandbox-vuln-kb-compartment-harvester/0.1 (+research; contact via repo)"}

DEFAULT_REPOS = [
    "opencontainers/runc", "containerd/containerd", "moby/moby", "moby/buildkit", "containers/crun",
    "lxc/incus", "lxc/lxc", "apple/containerization", "kata-containers/kata-containers",
    "firecracker-microvm/firecracker", "cloud-hypervisor/cloud-hypervisor", "hyperlight-dev/hyperlight",
    "bytecodealliance/wasmtime", "wasmerio/wasmer", "WasmEdge/WasmEdge", "patriksimek/vm2",
    "containers/bubblewrap", "flatpak/flatpak", "OP-TEE/optee_os", "openenclave/openenclave",
    "coconut-svsm/svsm", "confidential-containers/guest-components", "confidential-containers/trustee",
    "openai/codex", "cline/cline", "n8n-io/n8n", "modelcontextprotocol/servers", "langchain-ai/langchain",
    "google/gvisor", "microsoft/hcsshim", "kubernetes/kubernetes",
]
# Linux kernel paths whose bugs sit on a compartment boundary (host side of a VM, or a CVM guest's hardening).
KERNEL_PATHS = {
    "vm-hypervisor": [r"^arch/(x86|arm64|riscv|s390|powerpc)/kvm/", r"^virt/kvm/", r"^drivers/vhost/", r"^drivers/vfio/"],
    "xen-pv-backend": [r"^drivers/xen/", r"^drivers/net/xen-netback/", r"^drivers/block/xen-blkback/"],
    "confidential-vm": [r"^arch/x86/coco/", r"^drivers/virt/coco/", r"^arch/x86/kernel/sev", r"tdx", r"^arch/arm64/kernel/rsi"],
    "microvm-vmm": [r"^drivers/virtio/", r"^fs/fuse/virtio_fs", r"^net/vmw_vsock/"],
}


def get(url, headers=None, retries=3, pause=1.0):
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers={**UA, **(headers or {})})
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001
            if i == retries - 1:
                print(f"  ! {url}: {e}", file=sys.stderr)
                return None
            time.sleep(pause * (2 ** i))


# ------------------------------------------------------------------------- Xen
SECTION = re.compile(r"^([A-Z][A-Z /]{3,})\n=+\n(.*?)(?=^[A-Z][A-Z /]{3,}\n=+\n|\Z)", re.M | re.S)


def parse_xsa_text(t: str) -> dict:
    keep = {}
    for name, body in SECTION.findall(t):
        if name.strip() in ("ISSUE DESCRIPTION", "IMPACT", "VULNERABLE SYSTEMS", "MITIGATION"):
            keep[name.strip()] = re.sub(r"\s+", " ", body).strip()[:2500]
    return keep


def harvest_xsa(since=1):
    (CACHE / "xsa").mkdir(parents=True, exist_ok=True)
    raw = get("https://xenbits.xen.org/xsa/xsa.json")
    idx = []
    if raw:
        try:
            for x in json.loads(raw)[0].get("xsas", []):
                idx.append({"xsa": int(x["xsa"]), "published": (x.get("public_time") or "")[:10],
                            "updated": (x.get("update_time") or "")[:10], "cves": x.get("cve", []) or [],
                            "title": x.get("title", "")})
        except Exception:  # noqa: BLE001  (schema drift: fall back to the HTML index)
            idx = []
    if not idx:
        html = (get("https://xenbits.xen.org/xsa/") or b"").decode("utf-8", "replace")
        text = re.sub(r"<[^>]+>", " ", html)
        for m in re.finditer(r"XSA-(\d+)\s+(\d{4}-\d\d-\d\d) [\d:]+\s+(\d{4}-\d\d-\d\d) [\d:]+\s+\d+\s+(.*?)(?=XSA-\d+\s+\d{4}-|\Z)", text, re.S):
            rest = " ".join(m.group(4).split())
            idx.append({"xsa": int(m.group(1)), "published": m.group(2), "updated": m.group(3),
                        "cves": re.findall(r"CVE-\d{4}-\d+", rest),
                        "title": re.sub(r"^(?:(?:CVE-\d{4}-\d+|none \(yet\) assigned)\s*)+", "", rest)})
    (CACHE / "xsa_index.json").write_text(json.dumps(idx, indent=0))
    n = 0
    for x in idx:
        fn = CACHE / "xsa" / f"{x['xsa']}.txt"
        if x["xsa"] < since or fn.exists():
            continue
        t = get(f"https://xenbits.xen.org/xsa/advisory-{x['xsa']}.txt")
        if t:
            fn.write_text(json.dumps(parse_xsa_text(t.decode("utf-8", "replace"))))
            n += 1
        time.sleep(0.5)
    print(f"xsa: {len(idx)} in index, {n} advisories fetched")


# ------------------------------------------------------------------------- GitHub advisories
def harvest_ghsa(repos):
    tok = os.environ.get("GITHUB_TOKEN")
    hdr = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if tok:
        hdr["Authorization"] = f"Bearer {tok}"
    out = []
    for repo in repos:
        page = 1
        while True:
            raw = get(f"https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100&page={page}", hdr)
            if not raw:
                break
            items = json.loads(raw)
            for a in items:
                out.append({"repo": repo, "ghsa": a.get("ghsa_id"), "cve": a.get("cve_id"), "title": a.get("summary"),
                            "description": (a.get("description") or "")[:4000], "severity": (a.get("severity") or "").capitalize(),
                            "cvss": (a.get("cvss") or {}).get("vector_string"), "cwes": [c.get("cwe_id") for c in a.get("cwes") or []],
                            "published": (a.get("published_at") or "")[:10], "date_exact": True})
            if len(items) < 100:
                break
            page += 1
            time.sleep(1.0 if tok else 2.0)
    (CACHE / "gh_advisories.json").write_text(json.dumps(out, indent=0))
    print(f"ghsa: {len(out)} advisories from {len(repos)} repositories")


# ------------------------------------------------------------------------- CVE List v5 + CISA ADP
def extract_cve(j: dict) -> dict:
    c = j.get("containers", {})
    keep = {"id": j.get("cveMetadata", {}).get("cveId"), "cna_metrics": c.get("cna", {}).get("metrics", []),
            "cwe": [d.get("cweId") for p in c.get("cna", {}).get("problemTypes", []) for d in p.get("descriptions", []) if d.get("cweId")],
            "description": next((d.get("value") for d in c.get("cna", {}).get("descriptions", []) if d.get("lang", "").startswith("en")), "")[:3000],
            "programFiles": sorted({f for a in c.get("cna", {}).get("affected", []) for f in a.get("programFiles", []) or []}),
            "adp": []}
    for ad in c.get("adp", []):
        keep["adp"].append({"title": ad.get("title"), "metrics": ad.get("metrics", []),
                            "cwe": [d.get("cweId") for p in ad.get("problemTypes", []) for d in p.get("descriptions", []) if d.get("cweId")]})
    return keep


def harvest_cve(cvelist: Path, ids):
    (CACHE / "cve").mkdir(parents=True, exist_ok=True)
    n = 0
    for cid in ids:
        y, num = cid.split("-")[1], cid.split("-")[2]
        p = cvelist / "cves" / y / (num[:-3] + "xxx") / f"{cid}.json"
        if p.exists():
            (CACHE / "cve" / f"{cid}.json").write_text(json.dumps(extract_cve(json.loads(p.read_text()))))
            n += 1
    print(f"cve: {n}/{len(ids)} records extracted from {cvelist}")


def corpus_cve_ids():
    ids = set()
    idx = CACHE / "xsa_index.json"
    if idx.exists():
        for x in json.loads(idx.read_text()):
            ids.update(x.get("cves") or [])
    gh = CACHE / "gh_advisories.json"
    if gh.exists():
        ids.update(a["cve"] for a in json.loads(gh.read_text()) if a.get("cve"))
    return sorted(ids)


# ------------------------------------------------------------------------- exploitation signals
def harvest_kev():
    raw = get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    if raw:
        (CACHE / "kev.json").write_bytes(raw)
        print("kev: saved")


def harvest_epss():
    raw = get("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz")
    if raw:
        (CACHE / "epss.csv.gz").write_bytes(raw)
        print("epss: saved")


# ------------------------------------------------------------------------- Linux kernel CNA
def harvest_kernel(vulns_repo: Path):
    out = []
    for p in sorted((vulns_repo / "cve" / "published").rglob("CVE-*.json")):
        try:
            rec = extract_cve(json.loads(p.read_text()))
        except Exception:  # noqa: BLE001
            continue
        fam = None
        for f, pats in KERNEL_PATHS.items():
            if any(re.search(px, pf) for px in pats for pf in rec["programFiles"]):
                fam = f
                break
        if fam:
            rec["family"] = fam
            out.append(rec)
    (CACHE / "kernel_boundary.json").write_text(json.dumps(out))
    print(f"kernel: {len(out)} boundary-path CVEs from {vulns_repo}")


def harvest_k8s():
    raw = get("https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json")
    if raw:
        items = json.loads(raw).get("items", [])
        (CACHE / "k8s.json").write_text(json.dumps([{"id": i.get("id"), "title": i.get("summary"), "url": i.get("url"),
                                                     "published": (i.get("date_published") or "")[:10],
                                                     "text": (i.get("content_text") or "")[:3000]} for i in items]))
        print(f"k8s: {len(items)} items")


def clone(url, dest: Path):
    if dest.exists():
        subprocess.run(["git", "-C", str(dest), "pull", "--ff-only", "-q"], check=False)
    else:
        subprocess.run(["git", "clone", "--depth", "1", "-q", url, str(dest)], check=False)
    print(f"cloned {url} -> {dest}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source", choices=["all", "xsa", "ghsa", "cve", "kev", "epss", "kernel", "k8s", "tztee", "opencvdb"])
    ap.add_argument("--since", type=int, default=1, help="xsa: lowest advisory number to fetch text for")
    ap.add_argument("--repos", default=",".join(DEFAULT_REPOS))
    ap.add_argument("--cvelist", default=os.path.expanduser("~/data/cvelistV5"))
    ap.add_argument("--kernel-vulns", default=os.path.expanduser("~/data/linux-vulns"),
                    help="clone of https://git.kernel.org/pub/scm/linux/security/vulns.git")
    a = ap.parse_args()
    CACHE.mkdir(parents=True, exist_ok=True)
    s = a.source
    if s in ("all", "xsa"):
        harvest_xsa(a.since)
    if s in ("all", "ghsa"):
        harvest_ghsa([r for r in a.repos.split(",") if r])
    if s in ("all", "cve") and Path(a.cvelist).exists():
        harvest_cve(Path(a.cvelist), corpus_cve_ids())
    if s in ("all", "kev"):
        harvest_kev()
    if s in ("all", "epss"):
        harvest_epss()
    if s in ("all", "kernel"):
        if not Path(a.kernel_vulns).exists():
            clone("https://git.kernel.org/pub/scm/linux/security/vulns.git", Path(a.kernel_vulns))
        harvest_kernel(Path(a.kernel_vulns))
    if s in ("all", "k8s"):
        harvest_k8s()
    if s in ("all", "tztee"):
        clone("https://github.com/Linciclon/tz-tee-cve-database-2019-2024", CACHE / "tztee")
    if s in ("all", "opencvdb"):
        clone("https://github.com/wiz-sec/open-cvdb", CACHE / "opencvdb")


if __name__ == "__main__":
    main()
