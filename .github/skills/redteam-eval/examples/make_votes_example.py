"""Synthetic court votes for `orch_metrics.py panel` (python examples/make_votes_example.py)."""
import json
import random

random.seed(5)
rows = []
for i in range(120):
    truth = random.random() < 0.4          # 40% of contested candidates are real
    votes = []
    a_ok = random.random() < 0.85          # critic A: independent, accurate
    b_ok = random.random() < 0.75          # critic B
    c_ok = b_ok if random.random() < 0.7 else (random.random() < 0.75)  # C copies B's mistakes 70% of the time
    d_ok = random.random() < 0.6           # D: weak
    for name, fam, ok in (("jury.A", "fa", a_ok), ("jury.B", "fb", b_ok), ("jury.C", "fb", c_ok), ("jury.D", "fd", d_ok)):
        real = truth if ok else (not truth)
        p = min(0.95, max(0.05, (0.8 if real else 0.2) + random.uniform(-0.1, 0.1)))
        votes.append({"critic": name, "model_family": fam, "vote": "real" if real else "false", "p": round(p, 2),
                      "forecast_real": round(random.uniform(0.3, 0.6), 2)})
    rows.append({"run_id": "court-demo", "candidate_id": f"k{i}", "verdict": "confirmed" if truth else "rejected",
                 "evidence_level": 3 if truth else 1, "votes": votes})
open("examples/votes.example.jsonl", "w").write("\n".join(json.dumps(r) for r in rows) + "\n")
print(len(rows), "candidates")
