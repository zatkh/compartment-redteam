#!/usr/bin/env python3
"""One CLI for the compartment knowledge base (used by the agent and by mcp_server.py).

    python ckb.py search "virtio descriptor length" [--type record|class|work|product] [--arc S] [--k 8] [--json]
    python ckb.py classify --family vm-microvm-vmm --title "OOB write in virtio-pci transport" [--impact "..."] [--json]
    python ckb.py score --arc C --cls G1 --ch G --ol C --f 3 --dir OUT [--cd 1 --cx 0 --ap B --tm I --br P] [--cat tee --form secure-world --rch normal-world]
    python ckb.py show XSA-449
    python ckb.py matrix            # class family x compartment group shares from the pilot corpus
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("search"); s.add_argument("query"); s.add_argument("--type"); s.add_argument("--arc")
    s.add_argument("--family"); s.add_argument("--cls"); s.add_argument("--k", type=int, default=8); s.add_argument("--json", action="store_true")
    c = sub.add_parser("classify"); c.add_argument("--family", required=True); c.add_argument("--title", required=True)
    c.add_argument("--impact", default=""); c.add_argument("--description", default=""); c.add_argument("--json", action="store_true")
    sc = sub.add_parser("score")
    for k, d in (("arc", "C"), ("cls", "G1"), ("ch", "G"), ("ol", "C"), ("dir", "OUT"), ("ap", "B"), ("tm", "I"), ("br", "P"), ("ps", "T"), ("dt", "N")):
        sc.add_argument("--" + k, default=d)
    for k, d in (("f", 3), ("cd", 0), ("cx", 0)):
        sc.add_argument("--" + k, type=int, default=d)
    for k in ("cat", "form", "rch"):          # v0.2 TEE facets (optional)
        sc.add_argument("--" + k, default="")
    sh = sub.add_parser("show"); sh.add_argument("id")
    sub.add_parser("matrix")
    a = ap.parse_args()
    if a.cmd == "search":
        from search import load
        hits = load().search(a.query, a.k, type=a.type, arc=a.arc, family=a.family, cls=a.cls)
        if a.json:
            print(json.dumps(hits, indent=1, ensure_ascii=False))
        else:
            for h in hits:
                print(f"{h['score']:6.2f}  {h['id']:<34} {h['text'][:160]}")
    elif a.cmd == "classify":
        from prelabel import FAMILIES, FAMILY_ALIASES, prelabel
        a.family = FAMILY_ALIASES.get(a.family, a.family)
        if a.family not in FAMILIES:
            sys.exit(f"unknown family; choose one of: {', '.join(sorted(FAMILIES))}")
        print(json.dumps(prelabel({"family": a.family, "title": a.title, "impact": a.impact, "description": a.description}), indent=1))
    elif a.cmd == "score":
        from cbss import Finding
        fd = Finding(name="adhoc", arc=a.arc, cls=a.cls, ch=a.ch, ol=a.ol, f=a.f, direction=a.dir, cd=a.cd, cx=a.cx,
                     ap=a.ap, tm=a.tm, br=a.br, ps=a.ps, dt=a.dt, cat=a.cat, form=a.form, rch=a.rch)
        print(json.dumps({"vector": fd.vector(), "base": fd.base_level(), "level": fd.level(), "tier": fd.tier()}, indent=1))
    elif a.cmd == "show":
        for line in open(ROOT / "corpus" / "pilot_corpus.jsonl"):
            r = json.loads(line)
            if r["id"] == a.id or a.id in (r.get("aliases") or []):
                print(json.dumps(r, indent=1, ensure_ascii=False))
                return
        sys.exit("not found")
    elif a.cmd == "matrix":
        subprocess.run([sys.executable, str(HERE / "stats.py"), str(ROOT / "corpus" / "pilot_corpus.jsonl"), "--evidence-only"])


if __name__ == "__main__":
    main()
