#!/usr/bin/env python3
"""Daily pipeline: ingest -> enrich -> validate -> build -> brief.

  python scripts/run_daily.py [--skip-ingest] [--include-internal] [--sources osv,ghsa,...]

Writes build/DAILY_BRIEF.md: new candidates with suggested tags and the top
variant targets for each, KEV/EPSS changes, and the current coverage gaps.
The agent then triages the inbox (kbq.py promote/reject) and records hunts.
"""
import json
import subprocess
import sys
from pathlib import Path

from kb_common import DIRS, ROOT, load_yaml, today

PY = sys.executable
S = ROOT / "scripts"


def run(*args, check=False):
    print("$", " ".join(map(str, args)))
    r = subprocess.run([PY, *map(str, args)], cwd=ROOT, text=True, capture_output=True)
    print(r.stdout[-4000:], r.stderr[-2000:], sep="")
    if check and r.returncode:
        sys.exit(r.returncode)
    return r


def main():
    argv = sys.argv[1:]
    internal = "--include-internal" in argv
    if "--skip-ingest" not in argv:
        if "--sources" in argv:
            for s in argv[argv.index("--sources") + 1].split(","):
                run(S / "ingest.py", s, check=True)
        else:
            run(S / "ingest.py", "all", check=True)
    run(S / "validate.py", "--inbox", check=True)
    run(S / "build_index.py", *(["--include-internal"] if internal else []), check=True)

    inbox = sorted((DIRS["inbox"] / "vulns").glob("*.yaml")) if (DIRS["inbox"] / "vulns").exists() else []
    papers = sorted((DIRS["inbox"] / "works").glob("*.yaml")) if (DIRS["inbox"] / "works").exists() else []
    L = [f"# Daily sandbox vulnerability brief — {today()}", ""]
    last = ROOT / ".state" / "last_ingest.json"
    if last.exists():
        L += ["## Feed status", "", "| Source | Result |", "|---|---|",
              *[f"| {k} | {v} |" for k, v in json.loads(last.read_text())["report"].items()], ""]
    L += [f"## New vulnerability candidates ({len(inbox)})", ""]
    for p in inbox[:60]:
        r = load_yaml(p)
        st = r.get("suggested_tags", {})
        ex = r.get("exploit") or {}
        flag = " **KEV**" if ex.get("kev") else (f" EPSS {ex['epss']:.2f}" if isinstance(ex.get("epss"), float) else "")
        L.append(f"- **{r['id']}**{flag} → {', '.join(r.get('products', [])) or 'no product match'} — {(r.get('summary') or '')[:180]}")
        L.append(f"  - suggested: {st} · file: `{p.relative_to(ROOT)}`")
        if st.get("interface"):
            v = subprocess.run([PY, str(S / "kbq.py"), "--json", "variants", "--interface", st["interface"][0],
                                *(["--assumption", st["violated_assumption"][0]] if st.get("violated_assumption") else []),
                                "--top", "5"], cwd=ROOT, text=True, capture_output=True)
            if v.returncode == 0:
                t = json.loads(v.stdout)["targets"]
                L.append(f"  - variant targets: {', '.join(x['product'] for x in t) or '-'}")
    L += ["", f"## New paper candidates ({len(papers)})", ""]
    for p in papers[:40]:
        r = load_yaml(p)
        L.append(f"- **{r.get('title')}** ({r.get('year') or '?'}, {r.get('venue') or r.get('arxiv') or ''}) — "
                 f"suggested {r.get('suggested_tags', {})} · `{p.relative_to(ROOT)}`")
    g = subprocess.run([PY, str(S / "kbq.py"), "gaps"], cwd=ROOT, text=True, capture_output=True)
    L += ["", "## Coverage gaps (top rows)", "", *g.stdout.splitlines()[2:14]]
    L += ["", "## Agent to-do", "",
          "1. Triage every candidate: `kbq.py promote <file> --layer --interface --assumption --boundary [--root-cause]` or `kbq.py reject <file> --reason`.",
          "2. For each promoted vuln on a shared layer: `kbq.py variants <id> --write` and review the hunt records.",
          "3. Rebuild (`build_index.py`), commit on a branch and open a PR. Hunts stay in the private overlay, never in a public repo."]
    out = ROOT / "build" / "DAILY_BRIEF.md"
    out.write_text("\n".join(L) + "\n", encoding="utf-8")
    print(f"brief -> {out}")


if __name__ == "__main__":
    main()
