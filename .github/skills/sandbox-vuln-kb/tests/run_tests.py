#!/usr/bin/env python3
"""Offline end-to-end tests. Copies the package to a temp dir, runs the parsers on
fixtures, triages candidates, builds the index and runs every query command.
Usage: python tests/run_tests.py"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent
FAIL = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        FAIL.append(msg)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="svkb-"))
    root = tmp / "kb-pkg"
    shutil.copytree(SRC, root, ignore=shutil.ignore_patterns("build", ".state", "__pycache__", "*.zip"))
    for d in ("_inbox", "findings"):
        shutil.rmtree(root / "kb" / d, ignore_errors=True)
        (root / "kb" / d).mkdir(parents=True)
    os.environ["SVKB_ROOT"] = str(root)
    # never let a real private overlay leak into the public tests (they write hunt records)
    os.environ.pop("SVKB_PRIVATE_DIR", None)
    os.environ.pop("SVKB_FOCUS_OWNERS", None)
    sys.path.insert(0, str(root / "scripts"))
    import ingest
    from kb_common import products, write_inbox
    fx = root / "tests" / "fixtures"
    prods = products()

    r = ingest.parse_osv(json.loads((fx / "osv_vuln.json").read_text()), "runc")
    check(r["id"] == "CVE-2099-0001" and "GHSA-test-0001-aaaa" in r["aliases"], "OSV: CVE alias becomes canonical id")
    write_inbox("osv", r)

    r = ingest.parse_nvd(json.loads((fx / "nvd_page.json").read_text())["vulnerabilities"][0], prods)
    check("docker-sandboxes" in r["products"] and r["cvss"]["score"] == 8.8, "NVD: product match + CVSS")
    write_inbox("nvd", r)

    r = ingest.parse_cve5(json.loads((fx / "cve5_record.json").read_text()), prods)
    check(any(p.startswith("hyperlight") for p in r["products"]) and r["cwe"] == ["CWE-125"], "CVE5: product match + CWE")
    write_inbox("cvelist", r)

    recs = ingest.parse_msrc(json.loads((fx / "msrc_cvrf.json").read_text()), prods)
    by = {x["id"]: x for x in recs}
    check("windows-hyper-v" in by["CVE-2099-0004"]["products"], "MSRC: Hyper-V matched")
    check("chromium-sandbox" in by["CVE-2099-0005"]["products"], "MSRC: Edge matched")
    check(not by["CVE-2099-0006"]["products"], "MSRC: unrelated CVE not matched")
    for x in recs:
        if x["products"]:
            write_inbox("msrc", x)

    papers = ingest.parse_arxiv((fx / "arxiv.xml").read_text())
    check(len(papers) == 2 and papers[0]["arxiv"] == "2099.00001", "arXiv: parse + version strip")
    added = [ingest._paper_candidate(p, "arxiv") for p in papers]
    check(bool(added[0]) and not added[1], "arXiv: relevance filter keeps sandbox paper only")

    kev = ingest.parse_kev(json.loads((fx / "kev.json").read_text()))
    epss = ingest.parse_epss_csv((fx / "epss.csv").read_text())
    inbox_v = list((root / "kb" / "_inbox" / "vulns").glob("*.yaml"))
    n = ingest.enrich(inbox_v, kev, epss)
    import yaml
    rec = yaml.safe_load((root / "kb" / "_inbox" / "vulns" / "CVE-2099-0001.yaml").read_text())
    check(n >= 1 and rec["exploit"]["kev"] and abs(rec["exploit"]["epss"] - 0.4123) < 1e-6, "KEV/EPSS enrichment")

    def kbq(*a):
        return subprocess.run([sys.executable, str(root / "scripts" / "kbq.py"), *a], cwd=root, text=True, capture_output=True)

    def py(script, *a):
        return subprocess.run([sys.executable, str(root / "scripts" / script), *a], cwd=root, text=True, capture_output=True)

    v = py("validate.py", "--inbox")
    check(v.returncode == 0, f"validate (incl. inbox): {v.stdout.strip().splitlines()[0] if v.stdout else v.stderr[-300:]}")
    b = py("build_index.py")
    check(b.returncode == 0, "build index")
    check(kbq("inbox").returncode == 0, "kbq inbox")
    p = kbq("promote", "kb/_inbox/vulns/CVE-2099-0002.yaml", "--layer", "vmm", "--interface", "vsock-guest-agent",
            "--assumption", "timing", "--boundary", "guest->host", "--root-cause", "toctou-race", "--confidence", "0.9")
    check(p.returncode == 0 and (root / "kb" / "vulns" / "CVE-2099-0002.yaml").exists(), "promote candidate")
    bad = kbq("promote", "kb/_inbox/vulns/CVE-2099-0003.yaml", "--layer", "vmm", "--interface", "not-a-tag",
              "--assumption", "shape", "--boundary", "guest->host")
    check(bad.returncode != 0, "promote rejects unknown tag")
    check(kbq("reject", "kb/_inbox/vulns/CVE-2099-0003.yaml", "--reason", "test").returncode == 0, "reject candidate")
    w = next((root / "kb" / "_inbox" / "works").glob("*.yaml"))
    pw = kbq("promote", str(w.relative_to(root)), "--layer", "vmm", "--interface", "virtio-fs,vsock-guest-agent",
             "--kind", "paper", "--role", "attacks", "--note", "first study of host-side helpers")
    check(pw.returncode == 0 and (root / "kb" / "works" / w.name).exists(), "promote paper candidate")
    py("build_index.py")
    s = kbq("--json", "variants", "CVE-2099-0002", "--write")
    res = json.loads(s.stdout) if s.returncode == 0 else {}
    check(bool(res.get("targets")) and bool(res.get("written")), f"variants + hunt records ({len(res.get('targets', []))} targets)")
    check(any(t["product"].startswith("ms-") for t in res.get("targets", [])), "variants reach cloud platform records")
    for args in (["stats"], ["search", "virtio-fs symlink"], ["show", "CVE-2026-77179"], ["list", "--type", "vuln", "--interface", "config-file"],
                 ["surface", "ms-aca-sandboxes"], ["gaps"], ["tools", "--pluggable"], ["vocab", "violated_assumption"],
                 ["variants", "--interface", "host-function", "--assumption", "shape"]):
        r = kbq(*args)
        check(r.returncode == 0 and r.stdout.strip(), "kbq " + " ".join(args))
    v = py("validate.py")
    check(v.returncode == 0, "validate after triage (findings included)")
    pub = py("build_index.py", "--out", "build/public.sqlite")
    import sqlite3
    c = sqlite3.connect(root / "build" / "public.sqlite")
    leaked = c.execute("SELECT COUNT(*) FROM products WHERE internal=1").fetchone()[0] + c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    check(pub.returncode == 0 and leaked == 0, "shareable build excludes internal records and findings")
    c.close()

    # --- public-only package: no private records or markers ship in the package itself
    import yaml
    pkg_internal = [f.name for f in (SRC / "kb").glob("**/*.yaml") if (yaml.safe_load(f.read_text()) or {}).get("internal")]
    check(not pkg_internal, f"package holds no internal records {pkg_internal[:3]}")
    check(not any("\U0001F512" in f.read_text(encoding="utf-8", errors="ignore")
                  for f in SRC.rglob("*") if f.is_file() and f.suffix in (".md", ".yaml", ".json") and "build" not in f.parts),
          "package has no private-content markers")

    # --- private overlay: overrides, priorities and hunts stay outside the package (fictional data)
    priv = tmp / "private-overlay"
    (priv / "kb" / "products").mkdir(parents=True)
    (priv / "kb" / "findings").mkdir(parents=True)
    (priv / "kb" / "products" / "zz-test-private-platform.yaml").write_text(yaml.safe_dump({
        "id": "zz-test-private-platform", "type": "product", "kind": "platform", "name": "Test private platform",
        "owner": "Example Corp", "internal": False, "status": "curated", "layer": ["vmm"],
        "attack_surface": ["vsock-guest-agent"], "sources": ["fixture"]}))
    e2b = yaml.safe_load((root / "kb" / "products" / "e2b.yaml").read_text())
    e2b["name"] = "E2B (private notes)"
    (priv / "kb" / "products" / "e2b.yaml").write_text(yaml.safe_dump(e2b))
    (priv / "priorities.yaml").write_text("zz-test-private-platform: 1\nfirecracker-microvm-firecracker: 2\n")
    env = dict(os.environ, SVKB_PRIVATE_DIR=str(priv), SVKB_FOCUS_OWNERS="Example Corp")

    def run(script, *a):
        return subprocess.run([sys.executable, str(root / "scripts" / script), *a], cwd=root, text=True, capture_output=True, env=env)
    for f in (root / "kb" / "findings").glob("*.yaml"):
        f.unlink()
    check(run("build_index.py", "--include-internal").returncode == 0, "private build")
    c = sqlite3.connect(root / "build" / "kb.sqlite")
    row = c.execute("SELECT internal, priority FROM products WHERE id='zz-test-private-platform'").fetchone()
    check(row == (1, 1), f"overlay record forced internal with private priority {row}")
    check(c.execute("SELECT name FROM products WHERE id='e2b'").fetchone()[0] == "E2B (private notes)", "overlay overrides public record")
    c.close()
    s = run("kbq.py", "--json", "variants", "CVE-2099-0002", "--write")
    res = json.loads(s.stdout) if s.returncode == 0 else {}
    check(res.get("targets") and res["targets"][0]["product"] == "zz-test-private-platform", "private priority + focus owner rank first")
    check(any((priv / "kb" / "findings").glob("HUNT-*.yaml")) and not any((root / "kb" / "findings").glob("*.yaml")),
          "hunts go to the private overlay, not the package")
    check(run("validate.py").returncode == 0, "validate with private overlay")
    check(run("build_index.py", "--out", "build/public2.sqlite").returncode == 0, "shareable build with overlay present")
    c = sqlite3.connect(root / "build" / "public2.sqlite")
    leaks = (c.execute("SELECT COUNT(*) FROM products WHERE internal=1 OR priority IS NOT NULL").fetchone()[0]
             + c.execute("SELECT COUNT(*) FROM findings").fetchone()[0])
    check(leaks == 0 and c.execute("SELECT name FROM products WHERE id='e2b'").fetchone()[0] == "E2B",
          "shareable build ignores overlay records, priorities and hunts")
    c.close()
    # split so the public leak gate does not flag this deliberate private-URL fixture
    (root / "kb" / "products" / "leak-test.yaml").write_text(yaml.safe_dump({**e2b, "id": "leak-test", "internal": True,
        "evidence": "see https://contoso." + "sharepoint.com/sites/x"}))
    vp = root / "kb" / "vulns" / "CVE-2099-0002.yaml"
    vr = yaml.safe_load(vp.read_text())
    vr["products"] = [*(vr.get("products") or []), "zz-test-private-platform"]
    vp.write_text(yaml.safe_dump(vr, sort_keys=False))
    rv = run("validate.py")
    check(rv.returncode != 0 and "private-only ids" in rv.stdout, "validator blocks public links to private-only products")
    lv = py("validate.py")
    check(lv.returncode != 0 and "private URL pattern" in lv.stdout and "internal record in the public tree" in lv.stdout,
          "validator blocks internal records and private links in the public tree")
    ct = subprocess.run([sys.executable, str(root / "compartment" / "tests_compartment.py")], capture_output=True, text=True)
    check(ct.returncode == 0, "compartment module tests")
    mcp_in = "\n".join(json.dumps(m) for m in [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "compartment_score", "arguments":
            {"arc": "C", "cls": "A1", "ch": "G", "ol": "C", "f": 3, "dir": "DEP"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "compartment_search", "arguments":
            {"query": "symlink mount race runtime", "type": "record", "k": 3}}}]) + "\n"
    mo = subprocess.run([sys.executable, str(root / "scripts" / "mcp_server.py")], input=mcp_in, capture_output=True, text=True)
    outs = [json.loads(l) for l in mo.stdout.splitlines() if l.strip()]
    check(len(outs) == 2 and "Critical" in outs[0]["result"]["content"][0]["text"] and not outs[1]["result"]["isError"],
          "MCP compartment_score and compartment_search")
    print(f"\n{'ALL PASSED' if not FAIL else str(len(FAIL)) + ' FAILED'}  (temp dir {tmp})")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
