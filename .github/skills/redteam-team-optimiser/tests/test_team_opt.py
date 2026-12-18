#!/usr/bin/env python3
"""Offline self-test: python redteam-team-optimiser/tests/test_team_opt.py (from the package root)."""
import itertools
import json
import math
import random
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "scripts"))
import team_opt as to  # noqa: E402

S = str(HERE / "scripts" / "team_opt.py")
TEAM = str(HERE / "templates" / "team.example.yaml")
BAD = str(HERE / "examples" / "team.bad.example.yaml")
POOL = str(HERE / "examples" / "pool.example.yaml")
FIT = str(HERE / "examples" / "fit.example.yaml")
SCHEMA = HERE / "templates" / "team.schema.json"
EVAL = HERE.parent / "redteam-eval" / "examples"
E = 1.0 - 1.0 / math.e


def cli(*args, stdin=None):
    return subprocess.run([sys.executable, S, *args], capture_output=True, text=True, input=stdin)


def run_json(*args, code=0):
    out = cli(*args, "--json")
    assert out.returncode == code, (args, out.returncode, out.stderr)
    return json.loads(out.stdout)

# ----------------------------------------------------------------------------- 1. Hungarian


def brute_assign(cost):
    n, m = len(cost), len(cost[0])
    if n <= m:
        return min(sum(cost[i][j] for i, j in enumerate(p)) for p in itertools.permutations(range(m), n))
    return min(sum(cost[i][j] for j, i in enumerate(p)) for p in itertools.permutations(range(n), m))


def test_hungarian_matches_brute_force():
    rng = random.Random(1)
    checked = 0
    for _ in range(80):
        n, m = rng.randint(1, 7), rng.randint(1, 7)
        if n * m > 42:
            n, m = 6, 7
        if rng.random() < 0.3:
            n, m = m, n
        cost = [[rng.choice([rng.uniform(-5, 5), float(rng.randint(0, 3))]) for _ in range(m)] for _ in range(n)]
        assign, total = to.hungarian(cost)
        cols = [j for j in assign if j >= 0]
        assert len(cols) == len(set(cols)) == min(n, m)
        assert abs(total - sum(cost[i][j] for i, j in enumerate(assign) if j >= 0)) < 1e-9
        assert abs(total - brute_assign(cost)) < 1e-9, (cost, total)
        checked += 1
    assert checked >= 50


def test_solve_assignment_respects_forbidden_pairs():
    slots, copies = ["a", "b"], ["x", "y"]
    score = {("a", "x"): 1.0, ("b", "x"): 0.9}
    out, total = to.solve_assignment(slots, copies, lambda s, c: score.get((s, c)))
    assert out.count(None) == 1 and abs(total - 1.0) < 1e-12

# ----------------------------------------------------------------------------- 2. miss function, attempts fit


def test_miss_beta_matches_monte_carlo():
    rng = random.Random(2)
    for q, rho, k in [(0.2, 0.3, 5), (0.5, 0.6, 3), (0.1, 0.05, 10)]:
        a, b = to.beta_params(q, rho)
        n = 60000
        miss = 0
        for _ in range(n):
            qq = rng.betavariate(a, b)
            if all(rng.random() >= qq for _ in range(k)):
                miss += 1
        assert abs(miss / n - to.miss_beta(q, rho, k)) < 0.01, (q, rho, k, miss / n, to.miss_beta(q, rho, k))


def test_miss_beta_independent_limit():
    for q in (0.05, 0.3, 0.9):
        for k in range(0, 12):
            assert abs(to.miss_beta(q, 0.0, k) - (1 - q) ** k) < 1e-12
            assert abs(to.miss_beta(q, 1e-9, k) - (1 - q) ** k) < 1e-6
    # correlation slows recall: more misses than independent attempts
    assert to.miss_beta(0.2, 0.3, 5) > (0.8 ** 5)


def synthetic_logs(q, rho, bugs=400, runs=10, seed=3):
    rng = random.Random(seed)
    a, b = to.beta_params(q, rho)
    planted = [f"P{i}" for i in range(bugs)]
    run_rows = [{"run_id": f"C-s{r}", "config": "C", "planted": planted} for r in range(runs)]
    findings = []
    for pb in planted:
        qq = rng.betavariate(a, b)
        for r in range(runs):
            if rng.random() < qq:
                findings.append({"run_id": f"C-s{r}", "candidate_id": f"{pb}-{r}", "verdict": "confirmed",
                                 "planted_id": pb})
    # noise that the fit must ignore: rejected and other-config findings
    findings.append({"run_id": "C-s0", "candidate_id": "x", "verdict": "rejected", "planted_id": "P0"})
    return findings, run_rows


def test_attempts_fit_recovers_rho():
    for q, rho in [(0.3, 0.2), (0.15, 0.4), (0.5, 0.05)]:
        f, r = synthetic_logs(q, rho)
        fit = to.fit_attempts(f, r, "C")
        assert abs(fit["q"] - q) < 0.05, fit["q"]
        assert abs(fit["rho"] - rho) < 0.1, (rho, fit["rho"])
        assert abs(fit["R_harmonic"] - 10) < 1e-9


def test_attempts_recommendation():
    rows, k, reason = to.attempts_table(0.2, 0.3, 20, 40.0, 0.01, None)
    assert k == 14 and "min-gain" in reason
    rows, k, reason = to.attempts_table(0.2, 0.3, 20, 40.0, 0.0, 0.002)
    assert k == 2 and "switch" in reason      # attempt 3 gains 0.0741/40 < 0.002
    assert all(r1["recall"] <= r0["recall_independent"] + 1e-12 for r0, r1 in zip(rows, rows))

# ----------------------------------------------------------------------------- 3. compose


def random_pool(rng, quotas=False):
    cells = [{"id": f"c{i}", "prior": rng.uniform(0.05, 0.6), "value": rng.uniform(1, 5)} for i in range(rng.randint(1, 3))]
    cands = []
    for i in range(rng.randint(1, 4)):
        det = {c["id"]: rng.uniform(0.05, 0.9) for c in cells if rng.random() < 0.7}
        cands.append({"id": f"a{i}", "cost": float(rng.randint(5, 60)), "max_copies": rng.randint(1, 3),
                      "rho": rng.choice([0.0, rng.uniform(0.05, 0.8)]), "detect": det,
                      "groups": ["hunter", f"g{rng.randint(0, 1)}"]})
    spec = {"budget": float(rng.randint(20, 200)), "cells": cells, "candidates": cands}
    if quotas:
        spec["quotas"] = {"g0": rng.randint(1, 3)}
    return to.Pool(spec)


def test_compose_guarantees_against_brute_force():
    rng = random.Random(4)
    worst1 = worst3 = 1.0
    for _ in range(30):
        pool = random_pool(rng)
        _, opt = to.brute_force(pool)
        r1 = to.compose(pool, s=1)
        r3 = to.compose(pool, s=3)
        assert pool.feasible(r1["counts"]) and pool.feasible(r3["counts"])
        assert abs(r1["J"] - pool.J(r1["counts"])) < 1e-9
        if opt > 1e-12:
            worst1 = min(worst1, r1["J"] / opt)
            worst3 = min(worst3, r3["J"] / opt)
        assert r1["J"] >= E / 2 * opt - 1e-9, (r1["J"], opt)
        assert r3["J"] >= E * opt - 1e-9, (r3["J"], opt)
        assert r3["J"] <= opt + 1e-9
    assert worst3 >= worst1 - 1e-12 or worst3 >= E


def test_team_ratio_never_beats_best_single_ratio():
    rng = random.Random(5)
    for _ in range(40):
        pool = random_pool(rng)
        best_ratio = max(r["J_one_per_cost"] for r in to.best_single(pool))
        for _ in range(10):
            counts = [rng.randint(0, c["max_copies"]) for c in pool.cands]
            if sum(counts) == 0:
                continue
            assert pool.J(counts) / pool.cost(counts) <= best_ratio + 1e-12


def test_dr_submodular_marginals():
    rng = random.Random(6)
    for _ in range(30):
        pool = random_pool(rng)
        small = [rng.randint(0, c["max_copies"] - 1) if c["max_copies"] > 1 else 0 for c in pool.cands]
        big = [k + rng.randint(0, 1) for k in small]
        for i in range(pool.n):
            d_small = pool.J([k + (j == i) for j, k in enumerate(small)]) - pool.J(small)
            d_big = pool.J([k + (j == i) for j, k in enumerate(big)]) - pool.J(big)
            assert d_small >= d_big - 1e-12 and d_big >= -1e-12


def test_compose_respects_quotas_and_net_mode():
    rng = random.Random(7)
    for _ in range(15):
        pool = random_pool(rng, quotas=True)
        r = to.compose(pool, s=2)
        assert pool.feasible(r["counts"])
        g = pool.group_counts(r["counts"])
        assert g["g0"] <= pool.quotas["g0"]
        out = to.compose_report(pool, pool.budget, 1, lam=50.0, curve_n=3)
        for alt in out["net"]["alternatives"]:
            assert alt["net"] >= -1e-9          # both net algorithms never go below the empty team
        assert len(out["curve"]) == 3 and "independent" in out["independence_warning"]
    assert "calinescu-2011" in to.guarantee_text(pool, 3)

# ----------------------------------------------------------------------------- 4. jury


def test_jury_binomial_when_r_zero():
    for n in (1, 3, 5, 9):
        for p in (0.55, 0.7, 0.9):
            exact = sum(math.comb(n, x) * p ** x * (1 - p) ** (n - x) for x in range(n // 2 + 1, n + 1))
            assert abs(to.majority_acc(n, p, 0.0) - exact) < 1e-12


def test_jury_beta_binomial_matches_monte_carlo():
    rng = random.Random(8)
    for n, p, r in [(5, 0.7, 0.3), (7, 0.65, 0.15), (3, 0.8, 0.5)]:
        a, b = to.beta_params(p, r)
        trials = 60000
        ok = 0
        for _ in range(trials):
            qq = rng.betavariate(a, b)
            right = sum(rng.random() < qq for _ in range(n))
            ok += 2 * right > n
        assert abs(ok / trials - to.majority_acc(n, p, r)) < 0.01, (n, p, r)
    pmf = to.betabinom_pmf(9, 0.6, 0.2)
    assert abs(sum(pmf) - 1) < 1e-12


def test_jury_below_half_gets_worse():
    for r in (0.0, 0.2):
        accs = [to.majority_acc(n, 0.4, r) for n in range(1, 16, 2)]
        assert all(b < a for a, b in zip(accs, accs[1:])), accs
    out = run_json("jury", "--p", "0.4")
    assert out["warnings"] and out["recommend_n"] == 1


def test_weighted_majority_beats_simple():
    rng = random.Random(9)
    for _ in range(25):
        ps = [rng.uniform(0.5, 0.95) for _ in range(rng.randint(2, 9))]
        res = to.panel_accuracies(ps)
        assert res["weighted"] >= res["simple"] - 1e-12
        assert res["weighted"] >= max(ps) - 1e-12      # the optimal rule is never worse than its best member
    res = to.panel_accuracies([0.7, 0.7, 0.7])
    assert abs(res["weighted"] - res["simple"]) < 1e-12
    assert abs(res["simple"] - to.majority_acc(3, 0.7)) < 1e-12


def test_jury_limit_and_ceiling():
    out = run_json("jury", "--p", "0.7", "--r", "0.3")
    assert out["recommend_n"] == 5 and abs(out["n_eff_ceiling"] - 1 / 0.3) < 1e-12
    assert abs(out["accuracy_limit"] - to.majority_acc(2001, 0.7, 0.3)) < 2e-3

# ----------------------------------------------------------------------------- 5. lint


def rule_ids(rows, severity=None):
    return {r["rule"] for r in rows if severity is None or r["severity"] == severity}


def test_lint_good_example_is_clean():
    rows, s = to.lint_team(to.load_any(TEAM))
    assert not rule_ids(rows, "error"), rows
    assert not rule_ids(rows, "warn"), rows
    assert s["pipelines"] == 4 and s["panel_n"] == 3
    out = run_json("lint", TEAM, code=0)
    assert out["exit"] == 0 and out["counts"]["error"] == 0
    out = run_json("lint", TEAM, "--strict", code=0)


def test_lint_bad_example_hits_listed_rules():
    rows, _ = to.lint_team(to.load_any(BAD))
    briefed = {"T01", "T03", "T04", "T05", "T07", "T08", "T10", "T11", "T14", "T17", "T20"}
    commented = {"T02", "T06", "T09", "T12", "T15", "T16", "T18", "T19", "T21", "T22", "T23", "T26", "T27", "T28"}
    assert briefed | commented <= rule_ids(rows), sorted((briefed | commented) - rule_ids(rows))
    out = run_json("lint", BAD, code=1)
    assert out["exit"] == 1 and out["counts"]["error"] > 0
    assert cli("lint", BAD).returncode == 1


def test_lint_strict_exit_codes():
    team = to.load_any(TEAM)
    team["evaluation"]["heldout_split"] = False        # one warning, no error
    text = json.dumps(team)
    assert cli("lint", "-", stdin=text).returncode == 0
    assert cli("lint", "-", "--strict", stdin=text).returncode == 1
    team["protocol"]["aggregation"] = "unanimous"      # now an error
    assert cli("lint", "-", stdin=json.dumps(team)).returncode == 1


def test_lint_other_rules():
    team = to.load_any(TEAM)
    wide = [{"id": f"vmm|dev{i}|shape", "product": "microvm-x", "kind": "wide"} for i in range(5)]
    team["units"] += wide
    hunters = [{"id": f"h{i}", "role": "hunter", "family": "X", "tier": 3, "kind": "code",
                "method": "fuzzing" if i % 2 else "symbolic", "tools": 7} for i in range(6)]
    hunters[0]["persona"] = "a seasoned auditor"
    hunters[0].pop("method")
    team["pipelines"].append({"id": "p-wide", "units": [u["id"] for u in wide] + ["vmm|nowhere"], "attempts": 2,
                              "agents": hunters, "view": "device-models", "budget": 0})
    rows, _ = to.lint_team(team, assume_r=0.3)
    ids = {(r["rule"], r["severity"]) for r in rows}
    for want in [("T13", "info"), ("T24", "warn"), ("T25", "info"), ("T09", "info"), ("T00", "warn"),
                 ("T15", "warn")]:
        assert want in ids, (want, sorted(ids))
    team["review"]["panel"] = {"size": 6, "families": ["Z", "W"], "assumed_accuracy": 0.7}
    rows, _ = to.lint_team(team, assume_r=0.3)       # r falls back to --assume-r: member 6 adds < 0.2
    assert any(r["rule"] == "T20" and "member 6" in r["message"] for r in rows)
    rows, _ = to.lint_team({"name": "empty"})
    assert {"T00", "T01", "T03", "T05", "T06", "T20", "T23"} <= rule_ids(rows, "error")


def test_rules_catalogue():
    rules = run_json("rules")
    assert [r["id"] for r in rules] == [f"T{i:02d}" for i in range(0, 29)]
    for r in rules:
        assert set(r) == {"id", "levels", "principles", "check", "fix", "sources"}
        assert len(r["check"]) <= 160 and len(r["fix"]) <= 160, r["id"]
        assert r["levels"] and set(r["levels"]) <= {"error", "warn", "info"}
        assert all(isinstance(p, int) for p in r["principles"])
        assert all(isinstance(s, str) and s for s in r["sources"])


def check_schema(inst, sch, root, path="$"):
    """Validate the JSON-Schema subset used by team.schema.json (no external library)."""
    if "$ref" in sch:
        node = root
        for part in sch["$ref"].lstrip("#/").split("/"):
            node = node[part]
        return check_schema(inst, node, root, path)
    if "oneOf" in sch:
        ok = 0
        for sub in sch["oneOf"]:
            try:
                check_schema(inst, sub, root, path)
                ok += 1
            except AssertionError:
                pass
        assert ok == 1, f"{path}: matches {ok} oneOf branches"
        return
    if "enum" in sch:
        assert inst in sch["enum"], f"{path}: {inst!r} not in {sch['enum']}"
    t = sch.get("type")
    types = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int, "number": (int, float)}
    if t:
        assert isinstance(inst, types[t]) and not (t in ("integer", "number") and isinstance(inst, bool)), \
            f"{path}: expected {t}"
    if isinstance(inst, (int, float)) and not isinstance(inst, bool):
        assert inst >= sch.get("minimum", -math.inf) and inst <= sch.get("maximum", math.inf), path
        assert inst > sch.get("exclusiveMinimum", -math.inf), path
    if isinstance(inst, dict):
        for k in sch.get("required", []):
            assert k in inst, f"{path}: missing {k}"
        for k, v in inst.items():
            if k in sch.get("properties", {}):
                check_schema(v, sch["properties"][k], root, f"{path}.{k}")
    if isinstance(inst, list):
        assert len(inst) >= sch.get("minItems", 0) and len(inst) <= sch.get("maxItems", math.inf), path
        if "items" in sch:
            for i, v in enumerate(inst):
                check_schema(v, sch["items"], root, f"{path}[{i}]")


def test_schema_accepts_example():
    sch = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert sch["$schema"].endswith("2020-12/schema")
    check_schema(to.load_any(TEAM), sch, sch)
    bad = to.load_any(TEAM)
    bad["protocol"]["aggregation"] = "plurality"
    try:
        check_schema(bad, sch, sch)
    except AssertionError:
        return
    raise AssertionError("schema accepted an unknown aggregation")

# ----------------------------------------------------------------------------- 6. assign and CLI smoke


def test_assign_example_constraints():
    out = to.assign_team(to.load_any(FIT))
    rows = out["assignment"]
    prod = [r for r in rows if r["group"] == "producer"]
    rev = [r for r in rows if r["group"] == "reviewer"]
    tiers = [r["tier"] for r in prod]
    assert max(tiers) - min(tiers) <= 1
    assert not {r["family"] for r in rev} & {r["family"] for r in prod}
    assert out["unconstrained_fit"] >= out["total_fit"] - 1e-12
    assert abs(out["fit_given_up"] - (out["unconstrained_fit"] - out["total_fit"])) < 1e-12
    hunter = next(r for r in rows if r["role"] == "hunter")
    assert hunter["skills"][0] == "redteam-evidence-gate" and len(hunter["skills"]) <= 3
    assert "auto-written-x" not in hunter["skills"]
    assert not {"codeql-dataflow", "semgrep-dataflow"} <= set(hunter["skills"])
    reasons = {(e["skill"], e["reason"].split(" (")[0]) for e in out["skills_excluded"]}
    assert ("auto-written-x", "self-written and not verified") in reasons


def test_assign_reports_infeasible_slots():
    spec = {"roles": [{"id": "hunter", "slots": 1}, {"id": "judge", "slots": 1}],
            "models": [{"id": "X-large", "family": "X", "tier": 3}, {"id": "X-mid", "family": "X", "tier": 2}],
            "fit": {"X-large": {"hunter": 0.6, "judge": 0.7}, "X-mid": {"judge": 0.5}}, "tier_gap": 0}
    out = to.assign_team(spec)
    assert len(out["infeasible"]) == 1 and out["infeasible"][0]["role"] == "judge"
    assert "producer family" in out["infeasible"][0]["reason"]
    assert out["unconstrained_filled"] == 2


def test_cli_smoke_json():
    assert isinstance(run_json("rules"), list)
    run_json("lint", TEAM)
    run_json("lint", BAD, code=1)
    run_json("jury", "--p", "0.7", "--r", "0.3")
    run_json("jury", "--p", "0.8,0.7,0.6,0.6,0.55")
    run_json("attempts", "--q", "0.2", "--rho", "0.3", "--cost-per-attempt", "40")
    out = run_json("attempts", "--findings", str(EVAL / "findings.example.jsonl"),
                   "--runs", str(EVAL / "runs.example.jsonl"), "--config", "D")
    assert out["fit"]["bugs"] > 0 and 0 <= out["rho"] <= 0.99
    out = run_json("compose", POOL)
    assert out["spent"] <= 400 + 1e-9 and out["J"] >= out["best_single_J"] - 1e-9
    out = run_json("compose", POOL, "--enumerate", "2", "--lam", "300", "--curve", "4")
    assert out["net"]["choice"] and len(out["curve"]) == 4
    out = run_json("assign", FIT)
    assert out["filled"] == out["slots"]
    for args in (["rules"], ["lint", TEAM], ["jury", "--p", "0.6"], ["attempts", "--q", "0.3", "--rho", "0"],
                 ["compose", POOL, "--curve", "0"], ["assign", FIT]):
        assert cli(*args).returncode == 0, args


if __name__ == "__main__":
    fails = passed = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                passed += 1
                print("PASS", name)
            except Exception as e:  # noqa: BLE001
                fails += 1
                print("FAIL", name, type(e).__name__, e)
    if fails:
        print(f"{fails} test(s) failed, {passed} passed")
        sys.exit(1)
    print(f"{passed} tests passed")
