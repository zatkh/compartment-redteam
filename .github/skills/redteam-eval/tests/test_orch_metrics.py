#!/usr/bin/env python3
"""Offline self-test: python tests/test_orch_metrics.py"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "scripts"))
import orch_metrics as om  # noqa: E402

S = str(HERE / "scripts" / "orch_metrics.py")
F = str(HERE / "examples" / "findings.example.jsonl")
R = str(HERE / "examples" / "runs.example.jsonl")


def run(*args):
    out = subprocess.run([sys.executable, S, *args, "--json"], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def close(a, b, tol=1e-6):
    return abs(a - b) <= tol


def test_chapman_and_chao2():
    r = om.estimators([{1, 2, 3, 4}, {3, 4, 5}])
    assert r["overlap"] == 2
    assert close(r["chapman"], 5 * 4 / 3 - 1)
    r3 = om.estimators([{1, 2, 3}, {2, 3, 4}, {3, 5}])
    # counts: 1->1, 2->2, 3->3, 4->1, 5->1 ; Q1=3, Q2=1, k=3
    assert r3["found_once"] == 3 and r3["found_twice"] == 1
    assert close(r3["chao2"], 5 + (2 / 3) * 9 / 2)


def test_shapley_is_efficient():
    fs = [
        {"run_id": "r", "candidate_id": "1", "verdict": "confirmed", "bug_key": "a", "agent": "x"},
        {"run_id": "r", "candidate_id": "2", "verdict": "confirmed", "bug_key": "a", "agent": "y"},
        {"run_id": "r", "candidate_id": "3", "verdict": "confirmed", "bug_key": "b", "agent": "y"},
        {"run_id": "r", "candidate_id": "4", "verdict": "rejected", "bug_key": "c", "agent": "x"},
    ]
    credit, unique, total = om.shapley_coverage_run(fs, "agent", "none")
    assert close(credit["x"], 0.5) and close(credit["y"], 1.5) and close(total, 2.0)
    assert unique["y"] == 1 and unique["x"] == 0


def test_partition_identity():
    out = run("partition", F, "--runs", R, "--team", "D", "--mono", "x1=SX", "y1=SY")
    s = out["summary"]
    assert close(s["net_effect"], s["complementarity"] + s["selection"], 1e-9)


def test_select_prefers_complementary_mix():
    out = run("select", F, "--runs", R, "--config", "SX", "SY", "--budget", "120", "--include-planted")
    best_single = max(r["expected_coverage"] for r in out["single_config"])
    assert out["expected_coverage"] >= best_single
    assert set(out["team"]) == {"SX", "SY"}


def test_summary_and_skills_run():
    rows = run("summary", F, "--runs", R)
    assert {r["config"] for r in rows} >= {"SX", "SY", "D", "XX", "SW"}
    eff = {r["skill"]: r["effect"] for r in run("skills", F, "--runs", R, "--config", "SW")}
    assert eff["tla-plus"] > 0  # the example data gives this skill a real boost


V = str(HERE / "examples" / "votes.example.jsonl")
SURF = str(HERE / "examples" / "surfaces.example.yaml")


def test_panel_brown_kuncheva_identity():
    out = run("panel", V)
    s = out["summary"]
    assert close(s["majority_error"], s["avg_individual_error"] - s["good_diversity"] + s["bad_diversity"], 1e-9)
    assert 1.0 <= s["effective_panel_size"] <= s["critics"] + 1e-9
    w = {c["critic"]: c["logodds_weight"] for c in out["critics"]}
    assert w["jury.A"] > w["jury.D"]  # the accurate critic gets the larger weight


def test_allocate_spends_budget_and_equalises_margins():
    import math
    out = run("allocate", SURF)
    b = out["budget"]
    xs = out["surfaces"]
    assert close(sum(r["allocate"] for r in xs), b, 1e-6)
    lam = out["marginal_value_per_unit"]
    for r in xs:
        m = r["value"] * r["posterior"] * r["detect"] * math.exp(-r["detect"] * r["allocate"])
        if r["allocate"] > 1e-9:
            assert close(m, lam, 1e-6 * max(1.0, lam))
        else:
            assert m <= lam + 1e-9


def test_posterior_prior_drops_with_dry_runs():
    assert om.posterior_prior(0.5, 0.1, 0) == 0.5
    assert om.posterior_prior(0.5, 0.1, 10) < om.posterior_prior(0.5, 0.1, 5) < 0.5


if __name__ == "__main__":
    fails = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("PASS", name)
            except Exception as e:  # noqa: BLE001
                fails += 1
                print("FAIL", name, repr(e))
    sys.exit(1 if fails else 0)
