#!/usr/bin/env python3
"""Expand an ablation plan (templates/ablation.yaml) into a run matrix (JSONL) and check it.

  python scripts/plan_ablation.py templates/ablation.yaml --out runs.plan.jsonl

Checks: every arm spends the same budget per run; a jury never shares a vendor family with
hunters, harness writers or the defence; refuters differ from the hunter family; swarm arms
draw independent random skill subsets per run. Your runner executes each line and appends the
measured cost and members to the runs manifest used by orch_metrics.py.
"""
import argparse
import json
import random
import sys
from pathlib import Path

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required: pip install pyyaml")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("plan")
    p.add_argument("--out", default="runs.plan.jsonl")
    p.add_argument("--arms", nargs="*", help="subset of arms")
    p.add_argument("--seed", type=int, default=11)
    a = p.parse_args(argv)
    plan = yaml.safe_load(Path(a.plan).read_text(encoding="utf-8"))
    fam, vend = plan["families"], plan.get("vendor", {})
    budget, seeds = float(plan["budget_usd_per_run"]), int(plan["seeds"])
    rng = random.Random(a.seed)
    problems, lines = [], []
    for arm, spec in plan["arms"].items():
        if a.arms and arm not in a.arms:
            continue
        members = []
        for m in spec["members"]:
            for i in range(int(m.get("copies", 1))):
                members.append(dict(m, idx=i))
        total_share = sum(float(m.get("share", 0)) for m in members)
        if abs(total_share - 1.0) > 1e-6:
            problems.append(f"{arm}: budget shares sum to {total_share:.2f}, not 1.0")
        v = lambda lab: vend.get(lab, lab)  # noqa: E731
        hunters = {v(m["family"]) for m in members if m["role"] in ("hunter", "harness")}
        for m in members:
            if m["role"] == "jury":
                clash = ({v(m["family"])} & hunters) or (
                    {v(m["family"])} & {v(x["family"]) for x in members if x["role"] == "defence"})
                if clash and arm not in ("A", "C"):
                    problems.append(f"{arm}: jury family {m['family']} also hunts or defends")
            if m["role"] == "refuter" and v(m["family"]) in hunters and arm not in ("A", "C"):
                problems.append(f"{arm}: refuter family {m['family']} also hunts")
        for t in plan["targets"]:
            for s in range(1, seeds + 1):
                skills = None
                if spec.get("skills_random"):
                    pool, pr = spec["skills_random"]["pool"], float(spec["skills_random"].get("p", 0.5))
                    skills = [k for k in pool if rng.random() < pr]
                ms = []
                for m in members:
                    ms.append({
                        "agent": f"{m.get('team', arm)}.{m['role']}.{m['family']}.{m['idx']}",
                        "role": m["role"], "team": m.get("team", arm), "family_label": m["family"],
                        "model_family": v(m["family"]), "model": fam[m["family"]]["model"],
                        "kind": fam[m["family"]].get("kind"),
                        "budget_usd": round(budget * float(m.get("share", 0)), 4),
                        **({"skills": skills} if skills is not None and m["role"] == "hunter" else {}),
                    })
                lines.append({"run_id": f"{arm}-{t['id']}-s{s}", "config": arm, "seed": s,
                              "target": t["id"], "budget_usd": budget, "planted": t.get("planted", []),
                              "court": bool(spec.get("court")), "members": ms,
                              **({"skills": skills} if skills is not None else {})})
    Path(a.out).write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    print(f"{len(lines)} runs written to {a.out}")
    for arm in plan["arms"]:
        n = sum(1 for x in lines if x["config"] == arm)
        if n:
            print(f"  {arm}: {n} runs - {plan['arms'][arm].get('desc', '')}")
    if problems:
        print("\nCheck these before running:")
        for pr in problems:
            print("  -", pr)
        sys.exit(2)


if __name__ == "__main__":
    main()
