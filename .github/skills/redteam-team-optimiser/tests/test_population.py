#!/usr/bin/env python3
"""Offline self-test: python redteam-team-optimiser/tests/test_population.py"""
import itertools
import json
import math
import random
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
ROOT = HERE.parent
EVAL = ROOT / "redteam-eval"
sys.path.insert(0, str(HERE / "scripts"))
import population as pop  # noqa: E402

S = str(HERE / "scripts" / "population.py")
EX = HERE / "examples"
MON = EX / "monitor"
MON_ARGS = [str(MON / "findings.jsonl"), "--runs", str(MON / "runs.jsonl"), "--votes", str(MON / "votes.jsonl"),
            "--games", str(MON / "games.jsonl"), "--cheap-configs", "X-small"]


def run(*args, check=True):
    out = subprocess.run([sys.executable, S, *args, "--json"], capture_output=True, text=True, check=check)
    return json.loads(out.stdout)


def close(a, b, tol=1e-6):
    return abs(a - b) <= tol


def allclose(xs, ys, tol=1e-6):
    return len(xs) == len(ys) and all(close(a, b, tol) for a, b in zip(xs, ys))


# ----------------------------------------------------------------------------- 1. red-blue metagame


def test_matching_pennies():
    x, y, v = pop.solve_zero_sum([[1.0, 0.0], [0.0, 1.0]])
    assert close(v, 0.5) and allclose(x, [0.5, 0.5]) and allclose(y, [0.5, 0.5])


def test_rock_paper_scissors_red_blue():
    A = [[0.5, 0.0, 1.0], [1.0, 0.5, 0.0], [0.0, 1.0, 0.5]]
    x, y, v = pop.solve_zero_sum(A)
    assert close(v, 0.5) and allclose(x, [1 / 3] * 3) and allclose(y, [1 / 3] * 3)
    xr, yr, vr = pop.regret_matching_plus(A, 5000)
    assert close(vr, 0.5, 1e-3) and allclose(xr, [1 / 3] * 3, 1e-2)


def test_dominated_row_gets_zero_weight():
    A = [[0.7, 0.3, 0.5], [0.3, 0.7, 0.5], [0.2, 0.25, 0.1]]
    x, y, v = pop.solve_zero_sum(A)
    assert x[2] == 0.0 and close(x[0], 0.5) and close(x[1], 0.5) and close(v, 0.5)
    g = run("metagame", str(EX / "game.redblue.example.json"))
    dom = [r for r in g["red"] if r["red"] == "W-base-grep"][0]
    assert dom["weight"] == 0 and dom["action"] == "retire"
    assert g["exploitability"] < 1e-9


def test_random_games_exploitability_and_rmplus():
    rng = random.Random(11)
    for _ in range(15):
        A = [[rng.random() for _ in range(4)] for _ in range(5)]
        x, y, v = pop.solve_zero_sum(A)
        assert min(x) >= 0 and min(y) >= 0 and close(sum(x), 1) and close(sum(y), 1)
        assert pop.exploitability(A, x, y) < 1e-9
        assert close(max(pop.row_payoffs(A, y)), v, 1e-9) and close(min(pop.col_payoffs(A, x)), v, 1e-9)
        _, _, vr = pop.regret_matching_plus(A, 3000)
        assert close(v, vr, 5e-3), (v, vr)


def test_brute_force_support_check():
    """Enumerate square supports, solve the indifference equations, keep the best equilibrium."""
    rng = random.Random(5)
    for _ in range(6):
        A = [[rng.random() for _ in range(3)] for _ in range(4)]
        _, _, v = pop.solve_zero_sum(A)
        best = None
        for k in (1, 2, 3):
            for R in itertools.combinations(range(4), k):
                for C in itertools.combinations(range(3), k):
                    y = _solve_indiff([[A[i][j] for j in C] for i in R])
                    if y is None:
                        continue
                    yy = [0.0] * 3
                    for j, w in zip(C, y[:-1]):
                        yy[j] = w
                    if min(yy) < -1e-12:
                        continue
                    val = max(pop.row_payoffs(A, yy))
                    best = val if best is None else min(best, val)
        assert close(best, v, 1e-9), (best, v)


def _solve_indiff(M):
    """Solve M y = val 1, sum y = 1 by Gaussian elimination; returns y + [val] or None."""
    k = len(M)
    rows = [M[i] + [-1.0, 0.0] for i in range(k)] + [[1.0] * k + [0.0, 1.0]]
    n = k + 1
    for c in range(n):
        piv = max(range(c, n), key=lambda r: abs(rows[r][c]))
        if abs(rows[piv][c]) < 1e-12:
            return None
        rows[c], rows[piv] = rows[piv], rows[c]
        for r in range(n):
            if r != c:
                f = rows[r][c] / rows[c][c]
                rows[r] = [a - f * b for a, b in zip(rows[r], rows[c])]
    return [rows[i][-1] / rows[i][i] for i in range(n)]


# ----------------------------------------------------------------------------- 2. symmetric metagame

RPS = [[0.5, 0.0, 1.0], [1.0, 0.5, 0.0], [0.0, 1.0, 0.5]]


def test_rps_maxent_is_uniform():
    p, info = pop.maxent_nash(pop.antisymmetric(RPS))
    assert info["converged"] and allclose(p, [1 / 3] * 3)


def test_clone_leaves_ratings_unchanged():
    A = pop.antisymmetric(RPS)
    p, _ = pop.maxent_nash(A)
    base = pop.row_payoffs(A, p)
    W2 = [r + [r[0]] for r in RPS] + [RPS[0] + [0.5]]  # player 3 is an exact clone of rock (player 0)
    A2 = pop.antisymmetric(W2)
    p2, info = pop.maxent_nash(A2)
    r2 = pop.row_payoffs(A2, p2)
    assert info["converged"]
    assert allclose(r2[:3], base, 1e-3) and close(r2[3], r2[0], 1e-3)
    assert close(p2[0], 1 / 6, 1e-3) and close(p2[3], 1 / 6, 1e-3) and close(p2[1], 1 / 3, 1e-3)


def test_transitive_game_puts_all_weight_on_top():
    pi = [8.0, 4.0, 2.0, 1.0]
    W = [[pi[i] / (pi[i] + pi[j]) if i != j else 0.5 for j in range(4)] for i in range(4)]
    p, info = pop.maxent_nash(pop.antisymmetric(W))
    assert info["converged"] and allclose(p, [1.0, 0.0, 0.0, 0.0])


def test_maxent_with_active_constraint_off_support():
    """Equilibria are (0, a, 0, c) with 0.37 a <= 0.05 c; the maximum-entropy one sits on that boundary."""
    A = [[0.0, 0.37, -0.38, -0.05], [-0.37, 0.0, 0.18, 0.0], [0.38, -0.18, 0.0, -0.11], [0.05, 0.0, 0.11, 0.0]]
    assert pop.equilibrium_support(A) == [1, 3]
    for cap in (5000, 3):  # FISTA alone, and FISTA stopped early + Newton polish
        p, info = pop.maxent_nash(A, max_iter=cap)
        assert info["converged"] and close(p[1], 0.05 / 0.42, 1e-6) and p[0] == p[2] == 0.0


def test_maxent_random_games_with_clones():
    rng = random.Random(4)
    for _ in range(25):
        n = rng.randint(3, 7)
        W = [[0.5] * n for _ in range(n)]
        for i, j in itertools.combinations(range(n), 2):
            W[i][j] = rng.random()
            W[j][i] = 1 - W[i][j]
        k = rng.randrange(n)
        W = [r + [r[k]] for r in W] + [W[k] + [0.5]]
        A = pop.antisymmetric(W)
        p, info = pop.maxent_nash(A)
        p2, info2 = pop.maxent_nash(A, max_iter=10)
        assert info["converged"] and info2["converged"]
        assert min(pop.col_payoffs(A, p)) > -1e-6 and close(p[k], p[n], 1e-6) and allclose(p, p2, 1e-6)


def test_rps_has_one_cyclic_triple():
    n, total, _ = pop.cyclic_triples(pop.antisymmetric(RPS))
    assert (n, total) == (1, 1)
    pi = [8.0, 4.0, 2.0, 1.0]
    W = [[pi[i] / (pi[i] + pi[j]) if i != j else 0.5 for j in range(4)] for i in range(4)]
    assert pop.cyclic_triples(pop.antisymmetric(W))[0] == 0


def test_bradley_terry_recovers_strengths():
    pi = [1.0, 2.0, 4.0, 8.0, 3.0]
    n = len(pi)
    wins = [[1000 * pi[i] / (pi[i] + pi[j]) if i != j else 0 for j in range(n)] for i in range(n)]
    lg, prior = pop.bradley_terry(wins)
    want = [math.log(v) for v in pi]
    m = sum(want) / n
    assert prior == 0 and allclose(lg, [v - m for v in want], 1e-6)
    rng = random.Random(3)
    sw = [[0] * n for _ in range(n)]
    for i, j in itertools.combinations(range(n), 2):
        for _ in range(400):
            if rng.random() < pi[i] / (pi[i] + pi[j]):
                sw[i][j] += 1
            else:
                sw[j][i] += 1
    lg2, _ = pop.bradley_terry(sw)
    assert allclose(lg2, [v - m for v in want], 0.15)
    assert pop.kendall_tau(lg2, want) == 1.0


def test_symmetric_example():
    g = run("metagame", str(EX / "game.symmetric.example.json"), "--current", "1,1,1,1,1")
    w = {r["player"]: r["maxent_weight"] for r in g["players"]}
    assert g["converged"] and g["cyclic_triples"] >= 1
    assert w["W-base"] == 0 and w["X-large-v2"] == 0 and close(w["X-large"], 1 / 3, 1e-4)
    assert all(r["nash_rating"] <= 1e-9 for r in g["players"]) and g["current"]["exploitability"] > 0


# ----------------------------------------------------------------------------- 3. monitor


def _shapley_brute(players, finders, weights):
    def v(S):
        return sum(weights[b] for b, F in finders.items() if F & S)
    phi = {p: 0.0 for p in players}
    perms = list(itertools.permutations(players))
    for order in perms:
        S = set()
        for p in order:
            phi[p] += v(S | {p}) - v(S)
            S.add(p)
    return {p: x / len(perms) for p, x in phi.items()}


def test_shapley_matches_brute_force():
    rng = random.Random(9)
    players = ["a", "b", "c", "d"]
    for _ in range(10):
        finders = {f"b{k}": {p for p in players if rng.random() < 0.4} for k in range(6)}
        weights = {b: rng.choice([1.0, 2.0, 3.0]) for b in finders}
        fast = pop.shapley_coverage(finders, weights)
        brute = _shapley_brute(players, finders, weights)
        assert all(close(fast.get(p, 0.0), brute[p], 1e-9) for p in players)


def test_monitor_example_designed_statuses():
    out = run("monitor", *MON_ARGS)
    st = {c["id"]: c["status"] for c in out["checks"]}
    for cid in ("M03", "M07", "M09", "M10", "M11", "M12", "M13", "M14"):
        assert st[cid] == "ALARM", (cid, st[cid])
    for cid in ("M01", "M15"):
        assert st[cid] == "OK", (cid, st[cid])
    assert set(out["alarms"]) == {k for k, v in st.items() if v == "ALARM"}
    rc = subprocess.run([sys.executable, S, "monitor", *MON_ARGS, "--fail-on-alarm"], capture_output=True).returncode
    assert rc == 1


def test_monitor_without_optional_logs():
    out = run("monitor", str(EVAL / "examples" / "findings.example.jsonl"),
              "--runs", str(EVAL / "examples" / "runs.example.jsonl"),
              "--votes", str(EVAL / "examples" / "votes.example.jsonl"))
    st = {c["id"]: c["status"] for c in out["checks"]}
    assert len(st) == 15 and st["M01"] == "NO-DATA" and st["M08"] == "NO-DATA"
    rc = subprocess.run([sys.executable, S, "monitor", str(EVAL / "examples" / "findings.example.jsonl"),
                         "--fail-on-alarm"], capture_output=True).returncode
    assert rc in (0, 1)


def test_list_checks_catalogue():
    cat = run("monitor", "--list-checks")
    assert [c["id"] for c in cat] == [f"M{i:02d}" for i in range(1, 16)]
    for c in cat:
        assert set(c) == {"id", "pathology", "metric", "alarm", "needs", "remedy", "sources"}
        assert all(len(c[k]) <= 160 for k in ("metric", "alarm", "remedy")), c["id"]
        assert c["sources"] and c["needs"]


def test_catalogue_sources_exist():
    text = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "orchestration-research" / "data" / "works").glob("*.yaml"))
    for c in pop.CATALOGUE.values():
        for s in c["sources"]:
            assert f"id: {s}\n" in text, s


# ----------------------------------------------------------------------------- 4. schemas

TYPES = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "array": list, "object": dict,
         "null": type(None)}


def _check(v, sch, path):
    """Hand-rolled check of the schema subset used in redteam-eval/templates (no jsonschema dependency)."""
    if "enum" in sch:
        assert v in sch["enum"], (path, v)
    t = sch.get("type")
    if t:
        ts = t if isinstance(t, list) else [t]
        ok = any(isinstance(v, TYPES[x]) and not (x in ("integer", "number") and isinstance(v, bool)) for x in ts)
        assert ok, (path, v, t)
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        assert v >= sch.get("minimum", -math.inf) and v <= sch.get("maximum", math.inf), (path, v)
    if isinstance(v, dict):
        for req in sch.get("required", []):
            assert req in v, (path, "missing", req)
        for k, sub in sch.get("properties", {}).items():
            if k in v:
                _check(v[k], sub, f"{path}.{k}")
    if isinstance(v, list) and "items" in sch:
        for i, x in enumerate(v):
            _check(x, sch["items"], f"{path}[{i}]")


def _jsonl(p):
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_schemas_valid_and_accept_examples():
    fs = json.loads((EVAL / "templates" / "findings.schema.json").read_text(encoding="utf-8"))
    rs = json.loads((EVAL / "templates" / "runs.schema.json").read_text(encoding="utf-8"))
    assert fs["required"] == ["run_id", "candidate_id", "verdict"] and rs["required"] == ["run_id", "config"]
    for k in ("method", "claimed_level", "planted_negative", "unique_evidence", "addressed"):
        assert k in fs["properties"], k
    assert "initial_vote" in fs["properties"]["votes"]["items"]["properties"]
    assert {"round", "status"} <= set(rs["properties"])
    assert {"method", "tier"} <= set(rs["properties"]["members"]["items"]["properties"])
    for name in ("findings.example.jsonl", "votes.example.jsonl"):
        for i, r in enumerate(_jsonl(EVAL / "examples" / name)):
            _check(r, fs, f"{name}:{i + 1}")
    for i, r in enumerate(_jsonl(EVAL / "examples" / "runs.example.jsonl")):
        _check(r, rs, f"runs.example.jsonl:{i + 1}")
    for name in ("findings.jsonl", "votes.jsonl"):
        for i, r in enumerate(_jsonl(MON / name)):
            _check(r, fs, f"monitor/{name}:{i + 1}")
    for i, r in enumerate(_jsonl(MON / "runs.jsonl")):
        _check(r, rs, f"monitor/runs.jsonl:{i + 1}")


# ----------------------------------------------------------------------------- 5. CLI smoke


def test_cli_smoke():
    rb = run("metagame", str(EX / "game.redblue.example.json"), "--current", "1,1,1,1")
    assert rb["type"] == "red-blue" and "current" in rb and rb["disengagement"]["share_pairs_outside"] > 0
    rm = run("metagame", str(EX / "game.redblue.example.json"), "--solver", "rmplus", "--iters", "3000")
    assert close(rm["value"], rb["value"], 5e-3)
    sy = run("metagame", str(EX / "game.symmetric.example.json"))
    assert sy["type"] == "symmetric" and sy["kendall_tau"] is not None
    mo = run("monitor", *MON_ARGS, "--window", "3")
    assert len(mo["checks"]) == 15
    for args in (["metagame", str(EX / "game.redblue.example.json")], ["monitor", *MON_ARGS],
                 ["monitor", "--list-checks"]):
        out = subprocess.run([sys.executable, S, *args], capture_output=True, text=True, check=True).stdout
        assert out.strip()


def test_no_product_names():
    banned = ["anthrop" + "ic", "cl" + "aude", "son" + "net", "hai" + "ku", "op" + "us"]
    files = [HERE / "scripts" / "population.py", Path(__file__), EX / "make_monitor_example.py",
             EX / "game.redblue.example.json", EX / "game.symmetric.example.json"] + sorted(MON.glob("*.jsonl"))
    for p in files:
        low = p.read_text(encoding="utf-8").lower()
        for b in banned:
            assert b not in low, (p.name, b)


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
                print("FAIL", name, repr(e))
    print(f"{passed} tests passed" + (f", {fails} failed" if fails else ""))
    sys.exit(1 if fails else 0)
