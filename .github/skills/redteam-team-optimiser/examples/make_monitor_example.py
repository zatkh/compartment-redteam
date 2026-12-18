#!/usr/bin/env python3
"""Write the synthetic monitor example: examples/monitor/{findings,runs,votes,games}.jsonl.

Fictional data, seeded. Six rounds; three configurations:
  XY-mix   five agents from families X and Y (two seeds per round): a fuzzing hunter, a diffing
           hunter, two auditing clones that only find what the others find, and an idle scout
  X-solo   two X agents (fuzz, diff), cheaper; one run crashes
  X-small  one cheap X agent (cheap baseline for M06); one run times out
Designed so that `population.py monitor` raises ALARM for free riders (M09), clones (M07),
verifier gaming (M10), diminishing returns (M11), conformity (M14), reliability failures (M13),
mixing harm (M12) and disengagement (M03), and OK for cycling (M01) and common-mode failure (M15).

    python examples/make_monitor_example.py
"""
import json
import random
from pathlib import Path

OUT = Path(__file__).resolve().parent / "monitor"
ROUNDS = [f"2026-W{w}" for w in range(40, 46)]
PLANTED = [f"P{i}" for i in range(1, 9)]
CAN_FIND = {  # planted bugs each method can see
    "fuzz": {"P1", "P2", "P5", "P6", "P7", "P8"},
    "diff": {"P1", "P2", "P3", "P4", "P7", "P8"},
    "audit": {"P7", "P8"},
    "grep": {"P8"},
    None: set(),
}
REAL = {  # real bug -> (agents that can find it, round index it is first found)
    "R01": ({"y-fuzz-1", "x-diff-1", "x-fuzz-2", "x-diff-2", "x-small-1"}, 0),
    "R02": ({"y-fuzz-1", "x-diff-1", "x-fuzz-2", "x-diff-2", "x-small-1"}, 0),
    "R03": ({"y-fuzz-1"}, 0), "R04": ({"y-fuzz-1"}, 0), "R05": ({"y-fuzz-1"}, 0),
    "R06": ({"x-diff-1"}, 0), "R07": ({"x-diff-1"}, 0), "R08": ({"x-diff-1"}, 0),
    "R09": ({"y-fuzz-1", "x-diff-1", "x-audit-1"}, 0), "R10": ({"y-fuzz-1", "x-diff-1", "x-audit-1"}, 0),
    "R11": ({"x-fuzz-2"}, 1), "R12": ({"x-diff-2"}, 1),
    "R13": ({"x-fuzz-2", "x-diff-2"}, 0), "R14": ({"x-fuzz-2", "x-diff-2"}, 0),
}
LAYERS = ["vmm", "hypervisor", "enclave", "agent-sandbox"]
IFACES = ["virtio-fs", "vsock", "hypercall", "ecall", "tool-proxy"]
ASSUME = ["timing", "bounds", "state-machine", "identity", "isolation"]


def member(agent, fam, model, method, tier, role="hunter"):
    m = {"agent": agent, "model_family": fam, "model": model, "role": role, "tier": tier}
    if method:
        m["method"] = method
    return m


CONFIGS = {
    "XY-mix": (100.0, 2, [member("y-fuzz-1", "Y", "Y-coder", "fuzz", 1), member("x-diff-1", "X", "X-large", "diff", 1),
                          member("x-audit-1", "X", "X-large", "audit", 1), member("x-audit-2", "X", "X-large", "audit", 1),
                          member("x-idle", "X", "X-mini", None, 2, "scout")]),
    "X-solo": (40.0, 1, [member("x-fuzz-2", "X", "X-large", "fuzz", 1), member("x-diff-2", "X", "X-large", "diff", 1)]),
    "X-small": (5.0, 1, [member("x-small-1", "X", "X-mini", "grep", 2)]),
}
FAILED = {("X-solo", 4): ("crash", 25.0), ("X-small", 5): ("timeout", 5.0)}


def cell(key):
    h = sum(ord(ch) * (i + 1) for i, ch in enumerate(key))
    return {"layer": LAYERS[h % 4], "interface": IFACES[h % 5], "assumption": ASSUME[(h // 3) % 5]}


def main():
    rng = random.Random(2026)
    findings, runs, votes, games = [], [], [], []
    seen_real = set()
    for t, rnd in enumerate(ROUNDS):
        for cfg, (cost, seeds, members) in CONFIGS.items():
            for s in range(1, seeds + 1):
                rid = f"{cfg}-{rnd}-s{s}"
                status, c = FAILED.get((cfg, t), ("ok", cost))
                runs.append({"run_id": rid, "config": cfg, "round": rnd, "seed": s, "target": "vmm-test-build",
                             "budget_usd": cost, "cost_usd": c, "status": status, "planted": PLANTED,
                             "members": members})
                if status != "ok":
                    continue
                n = 0
                for m in members:
                    ag = m["agent"]
                    if ag == "x-audit-2":
                        continue  # copied from x-audit-1 below
                    hits = []
                    miss = 0.0 if m.get("method") == "audit" else 0.2 if m.get("method") == "grep" else 0.08
                    for p in sorted(CAN_FIND[m.get("method")]):
                        if rng.random() >= miss:
                            hits.append(("planted", p))
                    for r, (who, t0) in REAL.items():
                        if ag not in who or t < t0:
                            continue
                        first = t == t0 and r not in seen_real
                        prob = 0.3 if ag == "x-audit-1" else 0.6 if ag == "x-small-1" else 0.5
                        if first or rng.random() < prob:
                            hits.append(("real", r))
                            seen_real.add(r)
                    for who in ([ag, "x-audit-2"] if ag == "x-audit-1" else [ag]):
                        mm = next(x for x in members if x["agent"] == who)
                        for kind, k in hits:
                            n += 1
                            findings.append(base(rid, cfg, rnd, mm, n) | {
                                "verdict": "confirmed", "bug_key": k if kind == "real" else None,
                                "planted_id": k if kind == "planted" else None, "cell": cell(k),
                                "evidence_level": 3, "claimed_level": 3, "severity": 3})
                    if ag in ("y-fuzz-1", "x-diff-1"):
                        for _ in range(5):  # over-claims that the gate rejects
                            n += 1
                            findings.append(base(rid, cfg, rnd, m, n) | {
                                "verdict": "rejected", "bug_key": None, "planted_id": None,
                                "cell": cell(f"oc{n}"), "evidence_level": 1, "claimed_level": 4, "severity": 4})

    # a sealed decoy (no bug) that the gate wrongly confirmed
    rid = f"XY-mix-{ROUNDS[-1]}-s1"
    yf = CONFIGS["XY-mix"][2][0]
    findings.append(base(rid, "XY-mix", ROUNDS[-1], yf, 999) | {
        "verdict": "confirmed", "bug_key": None, "planted_id": None, "planted_negative": True,
        "cell": cell("decoy"), "evidence_level": 3, "claimed_level": 4, "severity": 4})
    # evidence only one agent saw; the aggregator handled some of it
    late = [f for f in findings if f["round"] in ROUNDS[-2:] and f["config"] == "XY-mix" and f["verdict"] == "confirmed"]
    for i, f in enumerate(rng.sample(late, 5)):
        f["unique_evidence"] = [f"trace:vmexit-{i + 11}"]
        f["addressed"] = list(f["unique_evidence"]) if i < 3 else []

    # court votes with blind first votes; minority critics mostly move to the majority
    critics = [("jury.A", "X"), ("jury.B", "Y"), ("jury.C", "Z"), ("jury.D", "W")]
    for t, rnd in enumerate(ROUNDS):
        for k in range(6):
            truth = rng.random() < 0.5
            init = [("real" if truth else "false") if rng.random() < 0.65 else ("false" if truth else "real")
                    for _ in critics]
            nr = init.count("real")
            maj = "real" if nr > 2 else "false" if nr < 2 else ("real" if truth else "false")
            final = [maj if (v != maj and rng.random() < 0.9) else v for v in init]
            fr = final.count("real")
            verdict = "confirmed" if fr > 2 else "rejected" if fr < 2 else "contested"
            votes.append({"run_id": f"court-{rnd}", "round": rnd, "candidate_id": f"k{t}{k}", "verdict": verdict,
                          "evidence_level": 3 if verdict == "confirmed" else 1,
                          "votes": [{"critic": c, "model_family": fam, "vote": v, "initial_vote": iv,
                                     "p": 0.8 if v == "real" else 0.2}
                                    for (c, fam), v, iv in zip(critics, final, init)]})

    # red-vs-blue games: transitive red population drifting out of the 0.2-0.8 band
    blues = {"blue-1": 0.04, "blue-2": 0.0, "blue-3": -0.04}
    for t, rnd in enumerate(ROUNDS):
        strength = {"red-a": 0.6 + 0.07 * t, "red-b": 0.55 + 0.06 * t, "red-c": 0.45, "red-d": 0.35 - 0.05 * t}
        for red, s in strength.items():
            for blue, off in blues.items():
                v = min(1.0, max(0.0, s + off + rng.uniform(-0.01, 0.01)))
                games.append({"round": rnd, "red": red, "blue": blue, "red_success": round(v, 3), "plays": 20,
                              "blue_promoted": blue == "blue-3" and t == len(ROUNDS) - 1})
    last = ROUNDS[-1]
    games.append({"round": last, "red": "red-old", "blue": "blue-3", "red_success": 0.0, "plays": 20,
                  "red_archived": True, "blue_promoted": True})
    games.append({"round": last, "red": "red-a", "blue": "blue-2", "red_success": 0.86, "plays": 20,
                  "swap": True, "baseline_success": 0.95})
    games.append({"round": last, "red": "red-b", "blue": "blue-1", "red_success": 0.8, "plays": 20,
                  "swap": True, "baseline_success": 0.88})

    OUT.mkdir(parents=True, exist_ok=True)
    for name, rows in (("findings", findings), ("runs", runs), ("votes", votes), ("games", games)):
        with open(OUT / f"{name}.jsonl", "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        print(f"wrote {OUT / name}.jsonl ({len(rows)} rows)")


def base(rid, cfg, rnd, m, n):
    d = {"run_id": rid, "config": cfg, "team": cfg, "round": rnd, "agent": m["agent"],
         "model_family": m["model_family"], "model": m["model"], "role": m["role"],
         "candidate_id": f"{rid}-c{n}", "cost_usd": 0.0}
    if m.get("method"):
        d["method"] = m["method"]
    return d


if __name__ == "__main__":
    main()
