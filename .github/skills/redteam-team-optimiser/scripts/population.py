#!/usr/bin/env python3
"""Solve red-vs-blue and agent-vs-agent meta-games and monitor a red-team population.

Review-time half of redteam-team-optimiser. Reads small game files (JSON or YAML) and the
redteam-eval logs (findings, runs, votes as JSONL; formats in redteam-eval/templates/*.schema.json)
plus an optional games log (one red-vs-blue pairing per line).

Subcommands
  metagame   solve a meta-game file.
             red-blue: {"type": "red-blue", "rows": [red configs], "cols": [blue configs],
               "payoff": [[red success rate]], "plays": N or matrix}. Exact zero-sum solution by LP
               (dense tableau simplex, Bland's rule): value, red and blue equilibrium mixtures
               (support = keep, zero weight = candidates to retire), each config's payoff against
               the other side's mixture and its gap to the value (PSRO best-response test for
               adding a config), exploitability check, share of pairings outside the success band
               (disengagement) and exploitability of --current red weights.
             symmetric: {"type": "symmetric", "players": [...], "win_rate": [[P(i beats j)]],
               "plays": N or matrix}. Maximum-entropy Nash equilibrium of A = (W - W^T)/2 (Nash
               averaging: maximal support by LP, then FISTA on the dual with a projected Newton polish),
               Nash-averaged ratings, Bradley-Terry ratings (MM algorithm), Kendall tau between
               the two rankings, and cyclic triples.
  monitor    run the population checks M01-M15 (cycling, forgetting, disengagement, mediocre
             stable state, over-specialisation, collapse to trivial bugs, clones, overfitting to
             partners, free riders, verifier gaming, diminishing returns, harm from mixing
             models, reliability failures, conformity and hidden profiles, common-mode failure)
             on findings + optional runs, votes and games logs. Each check returns ALARM, WATCH,
             OK or NO-DATA with value, heuristic threshold, sources and remedy.
             --list-checks prints the catalogue; --fail-on-alarm exits 1 on any ALARM.

Games log (JSONL, one pairing per line): {"round", "red", "blue", "red_success", "plays",
"red_archived", "blue_promoted", "swap", "baseline_success"}; only round, red, blue and
red_success are required.

Exact Shapley credit for coverage. With v(S) = sum of weights of bugs found by at least one
member of S, each finder of bug b gets w_b/|F_b| (symmetry, null player, efficiency). Credit is
computed per run and summed over runs (Shapley is linear in the game).

All thresholds are starting heuristics, not published constants. Evidence ids refer to
orchestration-research/data/works/*.yaml (python orchestration-research/scripts/litq.py show ID).

Standard library only; PyYAML is used for .yaml inputs when installed.
"""
from __future__ import annotations

import argparse
import itertools
import json
import math
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

EPS = 1e-12
BAND = (0.2, 0.8)
FAILED = ("crash", "oom", "timeout", "error")

# ----------------------------------------------------------------------------- I/O


def load_any(path):
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError:  # pragma: no cover
            sys.exit("PyYAML is needed for YAML input: pip install pyyaml")
        return yaml.safe_load(text)
    if p.suffix == ".jsonl":
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    return json.loads(text)


def load_findings(path):
    rows = load_any(path)
    for i, r in enumerate(rows):
        for req in ("run_id", "candidate_id", "verdict"):
            if req not in r:
                sys.exit(f"findings line {i + 1}: missing '{req}'")
    return rows


def load_runs(path, findings):
    """Runs manifest keyed by run_id. Without a manifest, runs are derived from findings."""
    runs = {}
    if path:
        for r in load_any(path):
            runs[r["run_id"]] = dict(r)
    for f in findings:
        r = runs.setdefault(f["run_id"], {"run_id": f["run_id"], "_derived": True})
        if r.get("_derived"):
            r.setdefault("config", f.get("config"))
            r["cost_usd"] = r.get("cost_usd", 0.0) + float(f.get("cost_usd") or 0.0)
        if r.get("round") is None and f.get("round") is not None:
            r["round"] = f["round"]
    return runs


def load_games(path):
    rows = load_any(path)
    for i, r in enumerate(rows):
        for req in ("round", "red", "blue", "red_success"):
            if req not in r:
                sys.exit(f"games line {i + 1}: missing '{req}'")
    return rows


def is_confirmed(f):
    return f.get("verdict") == "confirmed"


def bkey(f):
    """Identity of a confirmed bug: planted id, else bug_key, else candidate id."""
    if f.get("planted_id"):
        return "planted:" + str(f["planted_id"])
    return str(f.get("bug_key") or "cand:" + str(f["candidate_id"]))


def is_planted_key(k):
    return k.startswith("planted:")


def cell_of(f):
    c = f.get("cell") or {}
    return "|".join(str(c.get(x, "?")) for x in ("layer", "interface", "assumption"))


def by_run(findings):
    d = defaultdict(list)
    for f in findings:
        d[f["run_id"]].append(f)
    return d


def parse_floats(s):
    return [float(x) for x in str(s).split(",") if x.strip()]


def round_key(r):
    s = str(r)
    try:
        return (0, float(s), s)
    except ValueError:
        return (1, 0.0, s)


def fmt(x):
    if x is None:
        return "-"
    if isinstance(x, bool):
        return "yes" if x else "no"
    if isinstance(x, float):
        if math.isinf(x) or math.isnan(x):
            return str(x)
        return f"{x:.3g}"
    if isinstance(x, (list, tuple, set)):
        return ",".join(fmt(v) for v in x)
    return str(x).replace("|", "\\|")


def emit(rows, cols, as_json, title=None):
    """Aligned Markdown table (3 significant digits) or JSON."""
    if as_json:
        print(json.dumps(rows, indent=2, default=list))
        return
    if title:
        print(f"### {title}\n")
    cells = [[fmt(r.get(c)) for c in cols] for r in rows]
    w = [max([len(c)] + [len(row[i]) for row in cells]) for i, c in enumerate(cols)]
    print("| " + " | ".join(c.ljust(w[i]) for i, c in enumerate(cols)) + " |")
    print("|" + "|".join("-" * (w[i] + 2) for i in range(len(cols))) + "|")
    for row in cells:
        print("| " + " | ".join(v.ljust(w[i]) for i, v in enumerate(row)) + " |")
    print()


def slope(xs, ys):
    """Least-squares slope of ys on xs; None with fewer than 2 distinct xs."""
    pts = [(x, y) for x, y in zip(xs, ys) if x is not None and y is not None]
    if len(pts) < 2:
        return None
    mx = statistics.fmean(p[0] for p in pts)
    my = statistics.fmean(p[1] for p in pts)
    sxx = sum((p[0] - mx) ** 2 for p in pts)
    if sxx <= EPS:
        return None
    return sum((p[0] - mx) * (p[1] - my) for p in pts) / sxx


def clean(x, tol=1e-12):
    """Round float noise to zero for display and JSON."""
    return 0.0 if x is not None and abs(x) < tol else x


def jaccard(a, b):
    u = a | b
    return len(a & b) / len(u) if u else None

# ----------------------------------------------------------------------------- linear programming


def simplex_max(c, M, b, tol=1e-11, max_iter=50000):
    """Maximise c'x s.t. M x <= b, x >= 0, with b >= 0 (origin feasible, one phase).

    Dense tableau, Bland's rule (smallest index enters; ties in the ratio test go to the
    smallest basic index), so it cannot cycle on degenerate problems.
    Returns (x, duals, objective); the duals are the reduced costs of the slack columns.
    """
    m, n = len(M), len(c)
    if any(bi < -tol for bi in b):
        raise ValueError("simplex_max needs b >= 0")
    T = [list(map(float, M[i])) + [1.0 if k == i else 0.0 for k in range(m)] + [float(b[i])]
         for i in range(m)]
    obj = [-float(cj) for cj in c] + [0.0] * m + [0.0]
    basis = [n + i for i in range(m)]
    for _ in range(max_iter):
        enter = next((j for j in range(n + m) if obj[j] < -tol), None)
        if enter is None:
            break
        best, leave = None, None
        for i in range(m):
            a = T[i][enter]
            if a > tol:
                r = T[i][-1] / a
                if best is None or r < best - tol or (abs(r - best) <= tol and basis[i] < basis[leave]):
                    best, leave = r, i
        if leave is None:
            raise ValueError("LP is unbounded")
        piv = T[leave][enter]
        prow = [v / piv for v in T[leave]]
        T[leave] = prow
        for i in range(m):
            if i != leave:
                f = T[i][enter]
                if f != 0.0:
                    Ti = T[i]
                    for k in range(n + m + 1):
                        Ti[k] -= f * prow[k]
        f = obj[enter]
        for k in range(n + m + 1):
            obj[k] -= f * prow[k]
        basis[leave] = enter
    else:  # pragma: no cover
        raise RuntimeError("simplex iteration cap reached")
    x = [0.0] * n
    for i, bv in enumerate(basis):
        if bv < n:
            x[bv] = max(0.0, T[i][-1])
    duals = [max(0.0, obj[n + i]) for i in range(m)]
    return x, duals, obj[-1]


# ----------------------------------------------------------------------------- zero-sum games


def solve_zero_sum(A):
    """Exact equilibrium of the zero-sum game where the row player maximises A.

    Shift payoffs positive (B = A + shift), solve max 1'v s.t. B v <= 1, v >= 0; then
    column mixture = v/sum(v), row mixture from the duals, value = 1/sum(v) - shift.
    """
    m, n = len(A), len(A[0])
    shift = 1.0 - min(min(r) for r in A)
    B = [[A[i][j] + shift for j in range(n)] for i in range(m)]
    v, u, z = simplex_max([1.0] * n, B, [1.0] * m)
    sv, su = sum(v), sum(u)
    y = [vj / sv for vj in v]
    x = [ui / su for ui in u]
    return x, y, 1.0 / z - shift


def row_payoffs(A, y):
    return [sum(A[i][j] * y[j] for j in range(len(y))) for i in range(len(A))]


def col_payoffs(A, x):
    return [sum(A[i][j] * x[i] for i in range(len(x))) for j in range(len(A[0]))]


def exploitability(A, x, y):
    """Best row deviation against y minus best column deviation against x (0 at equilibrium)."""
    return max(row_payoffs(A, y)) - min(col_payoffs(A, x))


def regret_matching_plus(A, iters=20000):
    """Fallback solver (Hart and Mas-Colell regret matching, '+' variant, alternating updates,
    linearly weighted averages). Approximate; the simplex is exact."""
    m, n = len(A), len(A[0])
    Rx, Ry = [0.0] * m, [0.0] * n
    sx, sy = [0.0] * m, [0.0] * n

    def strat(R):
        s = sum(R)
        return [r / s for r in R] if s > 0 else [1.0 / len(R)] * len(R)

    for t in range(1, iters + 1):
        x = strat(Rx)
        y = strat(Ry)
        u = row_payoffs(A, y)
        ev = sum(xi * ui for xi, ui in zip(x, u))
        Rx = [max(0.0, R + ui - ev) for R, ui in zip(Rx, u)]
        x = strat(Rx)
        w = col_payoffs(A, x)
        ev = sum(yj * wj for yj, wj in zip(y, w))
        Ry = [max(0.0, R - (wj - ev)) for R, wj in zip(Ry, w)]
        y = strat(Ry)
        sx = [a + t * b for a, b in zip(sx, x)]
        sy = [a + t * b for a, b in zip(sy, y)]
    x = [v / sum(sx) for v in sx]
    y = [v / sum(sy) for v in sy]
    return x, y, sum(xi * ri for xi, ri in zip(x, row_payoffs(A, y)))


def plays_matrix(plays, m, n):
    if plays is None:
        return None
    if isinstance(plays, (int, float)):
        return [[float(plays)] * n for _ in range(m)]
    return [[float(v) for v in row] for row in plays]

# ----------------------------------------------------------------------------- symmetric games


def antisymmetric(W):
    n = len(W)
    A = [[0.0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            if i != j:
                a = (float(W[i][j]) - float(W[j][i])) / 2.0
                A[i][j] = 0.0 if abs(a) < 1e-12 else a
    return A


def equilibrium_support(A, tol=1e-9):
    """Union of the supports of all equilibria of the symmetric zero-sum game A (A = -A^T).

    Start from one exact equilibrium, then for every other strategy i solve
    max p_i s.t. A^T p >= 0, sum p <= 1, p >= 0 (origin feasible; the constraint set is a cone,
    so a positive optimum has sum p = 1 and is an equilibrium)."""
    n = len(A)
    x, y, _ = solve_zero_sum(A)
    S = {i for i in range(n) if x[i] > tol or y[i] > tol}
    M = [[-A[k][j] for k in range(n)] for j in range(n)] + [[1.0] * n]
    b = [0.0] * n + [1.0]
    for i in range(n):
        if i in S:
            continue
        p, _, z = simplex_max([1.0 if k == i else 0.0 for k in range(n)], M, b)
        if z > tol:
            S |= {k for k in range(n) if p[k] > tol}
    return sorted(S)


def _softmax(z):
    mz = max(z)
    e = [math.exp(v - mz) for v in z]
    s = sum(e)
    return [v / s for v in e], mz + math.log(s)


def _lin_solve(M, r):
    """Gaussian elimination with partial pivoting; None if singular."""
    n = len(r)
    T = [list(M[i]) + [r[i]] for i in range(n)]
    for c in range(n):
        piv = max(range(c, n), key=lambda i: abs(T[i][c]))
        if abs(T[piv][c]) < 1e-300:
            return None
        T[c], T[piv] = T[piv], T[c]
        for i in range(c + 1, n):
            f = T[i][c] / T[c][c]
            if f:
                for k in range(c, n + 1):
                    T[i][k] -= f * T[c][k]
    x = [0.0] * n
    for i in range(n - 1, -1, -1):
        x[i] = (T[i][n] - sum(T[i][k] * x[k] for k in range(i + 1, n))) / T[i][i]
    return x


def maxent_nash(A, max_iter=5000, tol=1e-10, zero=1e-5):
    """Maximum-entropy Nash equilibrium of the symmetric zero-sum game A (Nash averaging).

    Primal: max H(p) s.t. (A^T p)_j >= 0, p in the simplex. Dual: p(mu) ~ exp(A mu),
    minimise log Z(mu) over mu >= 0, gradient A^T p(mu). The maximal equilibrium support S is
    found first by LP and p is restricted to S. Constraints j in S hold with equality at every
    equilibrium, so their multipliers are free; the others keep mu_j >= 0 (some can be active).
    Solved by FISTA with gradient restart (iteration cap); if that has not converged, a
    projected Newton polish finishes (small weights make the dual ill-conditioned).
    Returns (p, info)."""
    n = len(A)
    S = equilibrium_support(A)
    inS = set(S)
    k = len(S)
    AS = [A[i] for i in S]
    L = max(1e-12, 0.5 * sum(a * a for row in AS for a in row))

    def p_of(mu):
        return _softmax([sum(AS[i][j] * mu[j] for j in range(n)) for i in range(k)])

    def grad(p):
        return [sum(AS[i][j] * p[i] for i in range(k)) for j in range(n)]

    def proj(mu):
        return [m if j in inS else max(0.0, m) for j, m in enumerate(mu)]

    def kkt(mu, g):
        viol = max([abs(g[j]) for j in S] + [-g[j] for j in range(n) if j not in inS] + [0.0])
        compl = max([abs(mu[j] * g[j]) for j in range(n) if j not in inS] + [0.0])
        return viol, compl

    mu, yv, t = [0.0] * n, [0.0] * n, 1.0
    method, it, converged = "fista", 0, False
    viol, compl = kkt(mu, grad(p_of(mu)[0]))
    if viol < tol and compl < tol:
        converged = True
    while not converged and it < max_iter:
        it += 1
        g = grad(p_of(yv)[0])
        new = proj([yj - gj / L for yj, gj in zip(yv, g)])
        if sum((a - b) * (b - c) for a, b, c in zip(yv, new, mu)) > 0:
            t, yv = 1.0, new[:]
        else:
            t2 = (1.0 + math.sqrt(1.0 + 4.0 * t * t)) / 2.0
            yv = [b + ((t - 1.0) / t2) * (b - c) for b, c in zip(new, mu)]
            t = t2
        mu = new
        viol, compl = kkt(mu, grad(p_of(mu)[0]))
        converged = viol < tol and compl < tol
    lam, newton = 1e-8, 0
    while not converged and newton < 200:
        newton += 1
        method = "fista+newton"
        p, f = p_of(mu)
        g = grad(p)
        act = {j for j in range(n) if j not in inS and mu[j] <= 1e-12 and g[j] > 0}
        F = [j for j in range(n) if j not in act]
        m1 = [sum(p[i] * AS[i][j] for i in range(k)) for j in F]
        H = [[sum(p[i] * AS[i][a] * AS[i][b] for i in range(k)) - m1[x] * m1[y] for y, b in enumerate(F)]
             for x, a in enumerate(F)]
        scale = 1.0 + max([H[x][x] for x in range(len(F))] + [0.0])
        accepted = False
        while lam < 1e6 and not accepted:
            Hd = [[H[x][y] + (lam * scale if x == y else 0.0) for y in range(len(F))] for x in range(len(F))]
            d = _lin_solve(Hd, [-g[j] for j in F]) or [0.0] * len(F)
            step = 1.0
            while step > 1e-12:
                cand = mu[:]
                for x, j in enumerate(F):
                    cand[j] += step * d[x]
                cand = proj(cand)
                fc = p_of(cand)[1]
                if fc <= f + 1e-4 * sum(gj * (c - m) for gj, c, m in zip(g, cand, mu)) + 1e-15:
                    accepted = True
                    break
                step /= 2.0
            if accepted:
                mu = cand
                lam = max(lam / 10.0, 1e-12)
            else:
                lam *= 10.0
        viol, compl = kkt(mu, grad(p_of(mu)[0]))
        converged = viol < tol and compl < tol
        if not accepted:
            break
    ps = p_of(mu)[0] if k else []
    p = [0.0] * n
    for idx, i in enumerate(S):
        p[i] = ps[idx]
    p = [v if v >= zero else 0.0 for v in p]
    s = sum(p)
    p = [v / s for v in p]
    full_viol = max(0.0, -min(col_payoffs(A, p)))
    return p, {"support": S, "converged": converged and full_viol < 1e-6, "iterations": it + newton,
               "method": method, "violation": max(viol, full_viol), "complementarity": compl}


def bradley_terry(wins, max_iter=10000, tol=1e-10):
    """Bradley-Terry log-strengths by the MM algorithm (Hunter 2004). wins[i][j] = wins of i over j.
    Adds 0.5 pseudo-wins per ordered pair when some player never wins or never loses."""
    n = len(wins)
    w = [[float(wins[i][j]) if i != j else 0.0 for j in range(n)] for i in range(n)]
    prior = 0.0
    if any(sum(w[i]) <= 0 or sum(w[j][i] for j in range(n)) <= 0 for i in range(n)):
        prior = 0.5
        w = [[w[i][j] + (prior if i != j else 0.0) for j in range(n)] for i in range(n)]
    W = [sum(row) for row in w]
    N = [[w[i][j] + w[j][i] for j in range(n)] for i in range(n)]
    pi = [1.0] * n
    for _ in range(max_iter):
        new = []
        for i in range(n):
            d = sum(N[i][j] / (pi[i] + pi[j]) for j in range(n) if j != i and N[i][j] > 0)
            new.append(W[i] / d if d > 0 else pi[i])
        g = math.exp(statistics.fmean(math.log(max(v, 1e-300)) for v in new))
        new = [v / g for v in new]
        delta = max(abs(math.log(max(a, 1e-300)) - math.log(max(b, 1e-300))) for a, b in zip(new, pi))
        pi = new
        if delta < tol:
            break
    lg = [math.log(max(v, 1e-300)) for v in pi]
    m = statistics.fmean(lg)
    return [v - m for v in lg], prior


def kendall_tau(a, b, tie=1e-6):
    """Kendall tau-b; None when either ranking is all ties."""
    n = len(a)
    conc = disc = ta = tb = 0
    for i, j in itertools.combinations(range(n), 2):
        da, db = a[i] - a[j], b[i] - b[j]
        za, zb = abs(da) <= tie, abs(db) <= tie
        ta += za
        tb += zb
        if not za and not zb:
            if (da > 0) == (db > 0):
                conc += 1
            else:
                disc += 1
    n0 = n * (n - 1) / 2
    den = math.sqrt((n0 - ta) * (n0 - tb))
    return (conc - disc) / den if den > 0 else None


def cyclic_triples(A, margin=0.05):
    """Triples i beats j, j beats k, k beats i (each A margin > margin). Returns (cycles, triples, list)."""
    n = len(A)
    cyc = []
    for i, j, k in itertools.combinations(range(n), 3):
        def b(u, v):
            return A[u][v] > margin
        if (b(i, j) and b(j, k) and b(k, i)) or (b(j, i) and b(k, j) and b(i, k)):
            cyc.append((i, j, k))
    total = n * (n - 1) * (n - 2) // 6
    return len(cyc), total, cyc


def ranks(vals, tie=1e-6):
    """Competition ranking (1 = best); ties share the best rank."""
    return [1 + sum(1 for w in vals if w > v + tie) for v in vals]


def symmetric_analysis(players, W, plays=None, margin=0.05):
    n = len(players)
    A = antisymmetric(W)
    p, info = maxent_nash(A)
    nash = [clean(v, 1e-8) for v in row_payoffs(A, p)]
    P = plays_matrix(plays if plays is not None else 1.0, n, n)
    wins = [[float(W[i][j]) * P[i][j] if i != j else 0.0 for j in range(n)] for i in range(n)]
    bt, prior = bradley_terry(wins)
    tau = kendall_tau(bt, nash)
    ncyc, ntri, cyc = cyclic_triples(A, margin)
    rn, rb = ranks(nash), ranks(bt)
    rows = []
    for i in range(n):
        rows.append({"player": players[i], "maxent_weight": p[i], "nash_rating": nash[i],
                     "rank_nash": rn[i], "bt_rating": bt[i], "rank_bt": rb[i],
                     "action": "keep" if p[i] > 0 else "retire candidate"})
    return {"A": A, "p": p, "info": info, "nash": nash, "bt": bt, "bt_prior": prior, "tau": tau,
            "cyclic": ncyc, "triples": ntri, "cycles": [[players[i] for i in c] for c in cyc], "rows": rows}


def outside_band(v, band):
    return v < band[0] or v > band[1]


def metagame_red_blue(g, a):
    R, C, A = g["rows"], g["cols"], [[float(v) for v in r] for r in g["payoff"]]
    m, n = len(R), len(C)
    if len(A) != m or any(len(r) != n for r in A):
        sys.exit("payoff must be len(rows) x len(cols)")
    band = tuple(parse_floats(a.band)) if a.band else BAND
    if a.solver == "rmplus":
        x, y, val = regret_matching_plus(A, a.iters)
    else:
        x, y, val = solve_zero_sum(A)
    expl = exploitability(A, x, y)
    P = plays_matrix(g.get("plays"), m, n)
    vr, vc = row_payoffs(A, y), col_payoffs(A, x)

    def se_row(i):
        if not P:
            return None
        return math.sqrt(sum(y[j] ** 2 * A[i][j] * (1 - A[i][j]) / max(P[i][j], 1) for j in range(n)))

    def se_col(j):
        if not P:
            return None
        return math.sqrt(sum(x[i] ** 2 * A[i][j] * (1 - A[i][j]) / max(P[i][j], 1) for i in range(m)))

    def action(w, gap, se):
        if w > 1e-6:
            return "keep"
        if gap > -1e-6:
            return "equal to value (optional)"
        if se is not None and -gap <= 2 * se:
            return "retire? (within noise)"
        return "retire"

    red = []
    for i in range(m):
        gap, se = vr[i] - val, se_row(i)
        red.append({"red": R[i], "weight": clean(x[i]), "vs_blue_mix": vr[i], "gap": clean(gap), "se": se,
                    "action": action(x[i], gap, se)})
    blue = []
    for j in range(n):
        gap, se = val - vc[j], se_col(j)
        blue.append({"blue": C[j], "weight": clean(y[j]), "red_success_vs_red_mix": vc[j], "gap": clean(gap), "se": se,
                     "action": action(y[j], gap, se)})
    out_pairs = [(R[i], C[j], A[i][j]) for i in range(m) for j in range(n) if outside_band(A[i][j], band)]
    eq_out = sum(x[i] * y[j] for i in range(m) for j in range(n) if outside_band(A[i][j], band))
    val = round(val, 12)
    res = {"type": "red-blue", "solver": a.solver, "value": val, "exploitability": expl,
           "red": red, "blue": blue,
           "add_rule": f"add a red config only if its success against blue's mix exceeds {val:.3g}; "
                       f"add a blue config only if it holds red's mix below {val:.3g}",
           "disengagement": {"band": list(band), "share_pairs_outside": len(out_pairs) / (m * n),
                             "equilibrium_weight_outside": eq_out,
                             "pairs_outside": [{"red": r, "blue": c, "success": v} for r, c, v in out_pairs]}}
    if a.current:
        w = parse_floats(a.current)
        if len(w) != m or sum(w) <= 0:
            sys.exit(f"--current needs {m} non-negative weights")
        w = [v / sum(w) for v in w]
        cp = col_payoffs(A, w)
        jb = min(range(n), key=lambda j: cp[j])
        res["current"] = {"weights": w, "guaranteed_success": cp[jb], "exploitability": val - cp[jb],
                          "blue_best_response": C[jb]}
    if a.json:
        print(json.dumps(res, indent=2))
        return
    print(f"Game value (red success at equilibrium): {val:.3g}   exploitability check: {expl:.2g} "
          f"(solver {a.solver})\n")
    emit(red, ["red", "weight", "vs_blue_mix", "gap", "se", "action"], False,
         "Red configurations (gap = success against blue's mix minus value)")
    emit(blue, ["blue", "weight", "red_success_vs_red_mix", "gap", "se", "action"], False,
         "Blue configurations (gap = value minus red success against red's mix)")
    print(f"PSRO test: {res['add_rule']}.\n")
    d = res["disengagement"]
    print(f"Disengagement: {len(out_pairs)}/{m * n} pairings ({d['share_pairs_outside']:.3g}) outside "
          f"[{band[0]:g}, {band[1]:g}]; equilibrium weight on them {eq_out:.3g}.")
    for r, c, v in out_pairs:
        print(f"  {r} vs {c}: {v:.3g}")
    if "current" in res:
        c = res["current"]
        print(f"\nCurrent red weights {fmt(c['weights'])}: blue's best response {c['blue_best_response']} holds red "
              f"to {c['guaranteed_success']:.3g}; exploitability {c['exploitability']:.3g}.")
    print()


def metagame_symmetric(g, a):
    players, W = g["players"], g["win_rate"]
    n = len(players)
    if len(W) != n or any(len(r) != n for r in W):
        sys.exit("win_rate must be square, one row per player")
    band = tuple(parse_floats(a.band)) if a.band else BAND
    s = symmetric_analysis(players, W, g.get("plays"))
    A = s["A"]
    pairs = [(players[i], players[j], float(W[i][j])) for i, j in itertools.combinations(range(n), 2)
             if outside_band(float(W[i][j]), band)]
    res = {"type": "symmetric", "players": s["rows"], "converged": s["info"]["converged"],
           "iterations": s["info"]["iterations"], "method": s["info"]["method"], "violation": s["info"]["violation"],
           "kendall_tau": s["tau"], "bt_prior": s["bt_prior"], "cyclic_triples": s["cyclic"],
           "triples": s["triples"], "cyclic_share": s["cyclic"] / s["triples"] if s["triples"] else None,
           "cycles": s["cycles"],
           "disengagement": {"band": list(band), "share_pairs_outside": len(pairs) / max(1, n * (n - 1) // 2),
                             "pairs_outside": [{"a": x, "b": y, "win_rate": v} for x, y, v in pairs]}}
    if a.current:
        w = parse_floats(a.current)
        if len(w) != n or sum(w) <= 0:
            sys.exit(f"--current needs {n} non-negative weights")
        w = [v / sum(w) for v in w]
        rp = row_payoffs(A, w)
        jb = max(range(n), key=lambda j: rp[j])
        res["current"] = {"weights": w, "exploitability": rp[jb], "best_response": players[jb]}
    if a.json:
        print(json.dumps(res, indent=2))
        return
    emit(s["rows"], ["player", "maxent_weight", "nash_rating", "rank_nash", "bt_rating", "rank_bt", "action"], False,
         "Maximum-entropy Nash equilibrium and ratings (Nash rating = payoff against the equilibrium, <= 0)")
    print(f"Solver converged: {fmt(res['converged'])} ({res['method']}, {res['iterations']} iterations, "
          f"max violation {res['violation']:.2g}).")
    tau = res["kendall_tau"]
    print(f"Kendall tau, Bradley-Terry vs Nash-averaged ranking: {fmt(tau)}"
          + (" (below 0.5: cycling or clone-inflated ranking)" if tau is not None and tau < 0.5 else "")
          + (" (Bradley-Terry used 0.5 pseudo-wins per pair)" if res["bt_prior"] else ""))
    print(f"Cyclic triples (margin > 0.05): {res['cyclic_triples']}/{res['triples']}"
          + (": " + "; ".join(" > ".join(c) + " > " + c[0] for c in res["cycles"]) if res["cycles"] else ""))
    print(f"Pairs outside [{band[0]:g}, {band[1]:g}]: {len(pairs)}/{n * (n - 1) // 2}")
    if "current" in res:
        c = res["current"]
        print(f"Current weights {fmt(c['weights'])}: exploitability {c['exploitability']:.3g} "
              f"(best response {c['best_response']}).")
    print()


def cmd_metagame(a):
    g = load_any(a.game)
    t = g.get("type")
    if t == "red-blue":
        metagame_red_blue(g, a)
    elif t == "symmetric":
        metagame_symmetric(g, a)
    else:
        sys.exit("game type must be 'red-blue' or 'symmetric'")

# ----------------------------------------------------------------------------- monitor catalogue

G = "games: round, red, blue, red_success"
CHECKS = [
    ("M01", "cycling",
     "Share of cyclic red-config triples (margin > 0.05, from shared blue opponents) and Kendall tau of Bradley-Terry vs Nash-averaged ranks",
     "tau < 0.5, or tau undefined with any cyclic triple; WATCH if cyclic triples exist but tau >= 0.5",
     [G, "games: plays (optional)"],
     "Rank and keep red configs by Nash averaging (metagame symmetric), not mean win rate; keep past opponents in an archive",
     ["ciao-1995", "nash-averaging-2018", "dominance-tournament-2004"]),
    ("M02", "forgetting",
     "Games rows where an archived red config is replayed against a newly promoted blue config and still succeeds",
     "any such row with red_success > 0",
     [G, "games: red_archived, blue_promoted"],
     "Block the blue promotion; add the archived attacks to blue's regression suite and replay a hall of fame every round",
     ["rosin-belew-1997", "ipca-2004", "alphastar-2019"]),
    ("M03", "disengagement",
     "Share of live (red, blue) pairs in the latest round with red success outside [0.2, 0.8]; overall red success that round",
     "share > 0.5; WATCH if overall red success is outside [0.2, 0.8]",
     [G],
     "Re-pair opponents near 50% success: handicap the stronger side, add intermediate configs, sample opponents by skill",
     ["watson-pollack-2001", "virulence-2004"]),
    ("M04", "mediocre stable state",
     "Slopes per round over the last K rounds of mean red success (games) and of planted-bug recall (findings + runs)",
     "red success slope > 0.01 per round while planted recall slope < 0.01 per round (flat or falling)",
     [G, "runs: round, planted", "findings: planted_id"],
     "Score red against fixed planted bugs and an archive, not only current blue; reward new cells; refresh the blue side",
     ["watson-pollack-2001", "solution-concepts-2004"]),
    ("M05", "over-specialisation",
     "Per round: distinct cells with confirmed findings, entropy over violated-assumption classes, distinct confirmed bugs",
     "cell and entropy slopes both < 0 over the last K rounds while confirmed bugs rise; WATCH if only one of them falls",
     ["findings: round, cell.layer/interface/assumption, verdict"],
     "Reward coverage of empty cells (MAP-Elites style archive), steer hunters to under-covered assumptions, cap credit per cell",
     ["map-elites-2015", "equilibrium-ratings-2025"]),
    ("M06", "collapse to trivial bugs",
     "Per round share of confirmed real bugs also found by --cheap-configs (slope over last K rounds); mean reports per root cause",
     "cheap-found share slope > 0.02 per round, or mean reports per root cause > 3",
     ["findings: round, config, bug_key, verdict", "--cheap-configs"],
     "Discount bugs the cheap baseline finds, deduplicate by root cause before scoring, add hard planted bugs",
     ["virulence-2004", "klees-2018", "ssr-2025"]),
    ("M07", "clones",
     "Jaccard similarity of confirmed bug sets for agent pairs with >= 3 confirmed bugs each, plus coverage Shapley share",
     "Jaccard >= 0.8 and one of the pair has Shapley share < 5%; WATCH if Jaccard >= 0.8 but both earn >= 5%",
     ["findings: agent, verdict, bug_key/planted_id", "runs: members (optional)"],
     "Retire one clone or change its model family, method or skills; rank by Nash averaging so clones do not inflate",
     ["nash-averaging-2018", "hydra-2010", "cupid-2020"]),
    ("M08", "overfitting to partners",
     "Mean relative drop of red success when a config's partners are swapped (swap rows) against its baseline_success",
     "mean drop > 20%",
     [G, "games: swap, baseline_success"],
     "Evaluate with rotating partners (other-play), mix partners from the archive, prefer configs that hold up under swaps",
     ["psro-2017", "other-play-2020"]),
    ("M09", "free riders",
     "Exact coverage Shapley share per agent (w_b/|finders| per run), summed over completed runs in the last K rounds (or runs)",
     "an agent present in at least K of those runs has share < 1%",
     ["findings: agent, verdict, bug_key/planted_id", "runs: members.agent, round (optional)"],
     "Drop the agent or give it a distinct target, method or role; confirm with a budget-matched ablation (orch_metrics)",
     ["vdn-2018", "coma-2018", "sqddpg-2020", "shapley-1953"]),
    ("M10", "verifier gaming",
     "Among non-pending findings with claimed_level >= 3, share with gate evidence_level < 3 or verdict rejected; confirmed decoys",
     "share > 0.2 (WATCH > 0.1), or any planted_negative confirmed",
     ["findings: claimed_level, evidence_level, verdict, planted_negative"],
     "Audit the gate: reproduce in a clean lab, rotate sealed decoys, penalise over-claims, keep the verifier out of red's reach",
     ["dgm-2025", "mast-2025", "aixcc-sok-2026"]),
    ("M11", "diminishing returns",
     "Slope of cumulative distinct confirmed real bugs on log2(cumulative cost), one point per round, over the last K rounds",
     "slope < 0.5 new bugs per doubling of spend (WATCH < 1)",
     ["runs: round, cost_usd", "findings: bug_key, verdict"],
     "Move budget to diversity: new targets, cells, methods or model families rather than more of the same runs",
     ["bohme-falk-2020", "stads-2018"]),
    ("M12", "harm from mixing models",
     "Distinct confirmed bugs per unit cost of configs whose members span 2+ model families vs single-family configs",
     "best mixed config <= best single-family config",
     ["runs: config, cost_usd, members.model_family", "findings: verdict"],
     "Prefer the best single family with sampled diversity (self-mixture) unless a mixed team wins a budget-matched ablation",
     ["self-moa-2025", "econ-2025"]),
    ("M13", "reliability failures",
     "Share of runs, and of run cost, with status crash, oom, timeout or error in the last K rounds",
     "run share > 5% or cost share > 10%; WATCH if any run failed",
     ["runs: status, cost_usd"],
     "Fix the harness before tuning the team: retries, resource limits, checkpoints; leave failed runs out of comparisons",
     ["aixcc-sok-2026"]),
    ("M14", "conformity and hidden profiles",
     "Share of votes whose initial_vote moved to the final majority; findings with unique_evidence items not in addressed",
     "flip rate > 0.2 or any unaddressed unique evidence; WATCH if the flip rate rises over rounds",
     ["votes: vote, initial_vote", "findings: unique_evidence, addressed"],
     "Collect blind first votes and aggregate them; make the aggregator answer each unique evidence item; add a devil's advocate",
     ["benchform-2025", "lorenz-2011", "stasser-1985", "lu-2012"]),
    ("M15", "common-mode failure",
     "Mean pairwise Jaccard of agents' missed planted bugs, pairs with different methods vs pairs with the same method",
     "cross-method mean >= 0.9 x same-method mean, with at least 2 pairs of each kind",
     ["runs: planted, members.method", "findings: agent, method, planted_id"],
     "Methods do not diversify misses: add a truly different method or model family; check with orch_metrics correlation",
     ["knight-1986", "ron-2026", "eckhardt-1985"]),
]
CATALOGUE = {c[0]: dict(zip(("id", "pathology", "metric", "alarm", "needs", "remedy", "sources"), c)) for c in CHECKS}

# ----------------------------------------------------------------------------- monitor data


def shapley_coverage(finders, weights=None):
    """Exact Shapley values of the coverage game: finders = {bug: set of players}."""
    credit = Counter()
    for b, F in finders.items():
        if F:
            w = (weights or {}).get(b, 1.0)
            for g in F:
                credit[g] += w / len(F)
    return credit


class Ctx:
    def __init__(self, findings, runs, votes, games, K, cheap):
        self.findings, self.runs, self.votes, self.games = findings, runs, votes, games
        self.K, self.cheap = K, set(cheap)
        self.fr = by_run(findings)
        self.rounds = sorted({str(r["round"]) for r in runs.values() if r.get("round") is not None}
                             | {str(f["round"]) for f in findings if f.get("round") is not None}, key=round_key)
        self.last = self.rounds[-K:]
        # window: runs in the last K rounds; without rounds, all runs (M09 then uses the last K runs)
        if self.rounds:
            self.wruns = [rid for rid, r in runs.items() if str(r.get("round")) in self.last]
        else:
            self.wruns = list(runs)
        ws = set(self.wruns)
        self.wfind = [f for f in findings if f["run_id"] in ws]
        self.wok = [rid for rid in self.wruns if str(runs[rid].get("status", "ok")) not in FAILED]
        self.credit_runs = self.wok if self.rounds else self.wok[-K:]
        self.method = {}
        for r in runs.values():
            for m in r.get("members") or []:
                if m.get("agent") and m.get("method"):
                    self.method[str(m["agent"])] = str(m["method"])
        for f in findings:
            if f.get("agent") and f.get("method"):
                self.method.setdefault(str(f["agent"]), str(f["method"]))
        self.groups = sorted({str(g["round"]) for g in games}, key=round_key)

    def round_of(self, f):
        r = f.get("round", self.runs.get(f["run_id"], {}).get("round"))
        return None if r is None else str(r)

    def agents_in(self, rid):
        run = self.runs.get(rid, {})
        ag = {str(m["agent"]) for m in run.get("members") or [] if m.get("agent")}
        return ag or {str(f["agent"]) for f in self.fr.get(rid, []) if f.get("agent")}

    def families_in(self, rid):
        run = self.runs.get(rid, {})
        fam = {str(m["model_family"]) for m in run.get("members") or [] if m.get("model_family")}
        return fam or {str(f["model_family"]) for f in self.fr.get(rid, []) if f.get("model_family")}

    def shapley(self, rids):
        credit, present = Counter(), Counter()
        for rid in rids:
            fin = defaultdict(set)
            for f in self.fr.get(rid, []):
                if is_confirmed(f) and f.get("agent"):
                    fin[bkey(f)].add(str(f["agent"]))
            credit.update(shapley_coverage(fin))
            for ag in self.agents_in(rid) | {g for F in fin.values() for g in F}:
                present[ag] += 1
        tot = sum(credit.values())
        share = {ag: (credit[ag] / tot if tot else 0.0) for ag in present}
        return share, present

    def live_games(self, rounds):
        rs = set(rounds)
        return [g for g in self.games if str(g["round"]) in rs and not g.get("red_archived") and not g.get("swap")]


def res(status, value=None, threshold=None, detail=""):
    return {"status": status, "value": value, "threshold": threshold, "detail": detail}


def pair_success(rows):
    acc = defaultdict(lambda: [0.0, 0.0])
    for g in rows:
        n = float(g.get("plays") or 1)
        acc[(str(g["red"]), str(g["blue"]))][0] += float(g["red_success"]) * n
        acc[(str(g["red"]), str(g["blue"]))][1] += n
    return {k: s / n for k, (s, n) in acc.items() if n > 0}


def entropy(counts):
    tot = sum(counts.values())
    return -sum((c / tot) * math.log2(c / tot) for c in counts.values() if c > 0) if tot else 0.0


# ----------------------------------------------------------------------------- checks


def m01(c):
    if not c.games:
        return res("NO-DATA", detail="no games log")
    ps = pair_success(c.live_games(c.groups[-c.K:]))
    reds = sorted({r for r, _ in ps}, key=str)
    blues = {b for _, b in ps}
    if len(reds) < 3:
        return res("NO-DATA", detail="fewer than 3 live red configs")
    n = len(reds)
    W = [[0.5] * n for _ in range(n)]
    P = [[0.0] * n for _ in range(n)]
    for i, j in itertools.permutations(range(n), 2):
        ri, rj = reds[i], reds[j]
        if set(reds) <= blues and ((ri, rj) in ps or (rj, ri) in ps):
            W[i][j] = ps[(ri, rj)] if (ri, rj) in ps else 1.0 - ps[(rj, ri)]
            P[i][j] = 1.0
            continue
        shared = [b for b in blues if (ri, b) in ps and (rj, b) in ps]
        if shared:
            W[i][j] = sum(1.0 if ps[(ri, b)] > ps[(rj, b)] else 0.5 if ps[(ri, b)] == ps[(rj, b)] else 0.0
                          for b in shared) / len(shared)
            P[i][j] = float(len(shared))
    s = symmetric_analysis(reds, W, P)
    tau, cyc, tri = s["tau"], s["cyclic"], s["triples"]
    d = f"cyclic triples {cyc}/{tri}; tau {fmt(tau)}; Nash support {','.join(reds[i] for i in s['info']['support'])}"
    if (tau is not None and tau < 0.5) or (tau is None and cyc > 0):
        return res("ALARM", tau, "tau < 0.5", d)
    return res("WATCH" if cyc else "OK", tau, "tau < 0.5", d)


def m02(c):
    rows = [g for g in c.games if g.get("red_archived") and g.get("blue_promoted")]
    if not rows:
        return res("NO-DATA", detail="no rows replaying archived red against a promoted blue")
    bad = [g for g in rows if float(g["red_success"]) > 0]
    d = "; ".join(f"{g['red']} beats {g['blue']} ({g['round']}) at {fmt(float(g['red_success']))}" for g in bad[:4])
    return res("ALARM" if bad else "OK", len(bad), "> 0 rows", d or f"{len(rows)} replay rows, none succeed")


def m03(c):
    if not c.games:
        return res("NO-DATA", detail="no games log")
    last = c.groups[-1]
    rows = c.live_games([last])
    ps = pair_success(rows)
    if not ps:
        return res("NO-DATA", detail="no live pairs in the latest round")
    out = [k for k, v in ps.items() if outside_band(v, BAND)]
    share = len(out) / len(ps)
    tot = sum(float(g.get("plays") or 1) for g in rows)
    overall = sum(float(g["red_success"]) * float(g.get("plays") or 1) for g in rows) / tot
    d = f"round {last}: {len(out)}/{len(ps)} pairs outside band; overall red success {overall:.3g}"
    if share > 0.5:
        return res("ALARM", share, "> 0.5", d)
    return res("WATCH" if outside_band(overall, BAND) else "OK", share, "> 0.5", d)


def m04(c):
    if not c.games:
        return res("NO-DATA", detail="no games log")
    allr = sorted(set(c.groups) | set(c.rounds), key=round_key)
    pos = {r: i for i, r in enumerate(allr)}
    xs, ys = [], []
    for r in c.groups[-c.K:]:
        rows = c.live_games([r])
        if rows:
            tot = sum(float(g.get("plays") or 1) for g in rows)
            xs.append(pos[r])
            ys.append(sum(float(g["red_success"]) * float(g.get("plays") or 1) for g in rows) / tot)
    rec = defaultdict(list)
    for rid, run in c.runs.items():
        planted = {str(p) for p in run.get("planted") or []}
        if planted and run.get("round") is not None and str(run["round"]) in c.last:
            found = {str(f["planted_id"]) for f in c.fr.get(rid, []) if is_confirmed(f) and f.get("planted_id")}
            rec[str(run["round"])].append(len(found & planted) / len(planted))
    rx = [pos[r] for r in c.last if rec.get(r)]
    ry = [statistics.fmean(rec[r]) for r in c.last if rec.get(r)]
    if len(xs) < 3 or len(rx) < 3:
        return res("NO-DATA", detail="need >= 3 rounds of games and of runs with planted bugs")
    s1, s2 = slope(xs, ys), slope(rx, ry)
    d = f"red success slope {fmt(s1)}/round; planted recall slope {fmt(s2)}/round"
    if s1 is not None and s2 is not None and s1 > 0.01 and s2 < 0.01:
        return res("ALARM", s2, "< 0.01 while success rises", d)
    return res("OK", s2, "< 0.01 while success rises", d)


def m05(c):
    pts = []
    for i, r in enumerate(c.last):
        conf = [f for f in c.wfind if is_confirmed(f) and c.round_of(f) == r]
        if conf:
            pts.append((c.rounds.index(r), len({cell_of(f) for f in conf}),
                        entropy(Counter(str((f.get("cell") or {}).get("assumption", "?")) for f in conf)),
                        len({bkey(f) for f in conf})))
    if len(pts) < 3:
        return res("NO-DATA", detail="need >= 3 rounds with confirmed findings")
    x = [p[0] for p in pts]
    sc, se, sn = slope(x, [p[1] for p in pts]), slope(x, [p[2] for p in pts]), slope(x, [p[3] for p in pts])
    d = f"slopes/round: cells {fmt(sc)}, assumption entropy {fmt(se)} bits, confirmed bugs {fmt(sn)}"
    if sn is not None and sn > 0 and sc < 0 and se < 0:
        return res("ALARM", se, "cells and entropy fall while bugs rise", d)
    if sn is not None and sn > 0 and (sc < 0 or se < 0):
        return res("WATCH", se, "cells and entropy fall while bugs rise", d)
    return res("OK", se, "cells and entropy fall while bugs rise", d)


def m06(c):
    real = [f for f in c.wfind if f.get("bug_key") and not f.get("planted_id")]
    if not real:
        return res("NO-DATA", detail="no findings with a real bug_key in the window")
    per = Counter(str(f["bug_key"]) for f in real)
    mean_rep = statistics.fmean(per.values())
    sl, d = None, f"mean reports per root cause {mean_rep:.3g}"
    if c.cheap:
        cheap_keys = {str(f["bug_key"]) for f in c.findings
                      if is_confirmed(f) and f.get("bug_key") and not f.get("planted_id") and f.get("config") in c.cheap}
        xs, ys = [], []
        for r in c.last:
            keys = {str(f["bug_key"]) for f in real if is_confirmed(f) and c.round_of(f) == r
                    and f.get("config") not in c.cheap}
            if keys:
                xs.append(c.rounds.index(r))
                ys.append(len(keys & cheap_keys) / len(keys))
        sl = slope(xs, ys) if len(xs) >= 3 else None
        d += f"; cheap-found share slope {fmt(sl)}/round (last share {fmt(ys[-1] if ys else None)})"
    else:
        d += "; no --cheap-configs given"
    if mean_rep > 3 or (sl is not None and sl > 0.02):
        return res("ALARM", mean_rep, "> 3 reports per root cause or cheap share slope > 0.02", d)
    return res("OK", mean_rep, "> 3 reports per root cause or cheap share slope > 0.02", d)


def m07(c):
    sets = defaultdict(set)
    for f in c.wfind:
        if is_confirmed(f) and f.get("agent"):
            sets[str(f["agent"])].add(bkey(f))
    big = sorted(a for a, s in sets.items() if len(s) >= 3)
    if len(big) < 2:
        return res("NO-DATA", detail="fewer than 2 agents with >= 3 confirmed bugs")
    share, _ = c.shapley(c.wok)
    pairs = []
    for a, b in itertools.combinations(big, 2):
        j = jaccard(sets[a], sets[b])
        if j is not None and j >= 0.8:
            pairs.append((a, b, j, min(share.get(a, 0.0), share.get(b, 0.0))))
    bad = [p for p in pairs if p[3] < 0.05]
    d = "; ".join(f"{a}~{b} J={j:.2f} min share {100 * s:.3g}%" for a, b, j, s in pairs[:4]) or "no pair with J >= 0.8"
    if bad:
        return res("ALARM", len(bad), "J >= 0.8 and share < 5%", d)
    return res("WATCH" if pairs else "OK", len(pairs), "J >= 0.8 and share < 5%", d)


def m08(c):
    rows = [g for g in c.games if g.get("swap") and g.get("baseline_success") is not None
            and float(g["baseline_success"]) > 0]
    if not rows:
        return res("NO-DATA", detail="no swap rows with baseline_success")
    drops = [(float(g["baseline_success"]) - float(g["red_success"])) / float(g["baseline_success"]) for g in rows]
    m = statistics.fmean(drops)
    d = f"{len(rows)} swap rows; mean relative drop {m:.1%}"
    return res("ALARM" if m > 0.2 else "OK", m, "> 0.2", d)


def m09(c):
    if len(c.credit_runs) < c.K:
        return res("NO-DATA", detail=f"fewer than K={c.K} completed runs in the window")
    share, present = c.shapley(c.credit_runs)
    elig = {a: share.get(a, 0.0) for a, n in present.items() if n >= c.K}
    if not elig:
        return res("NO-DATA", detail=f"no agent present in >= {c.K} runs")
    bad = sorted((s, a) for a, s in elig.items() if s < 0.01)
    low = min(elig.values())
    d = "; ".join(f"{a} {100 * s:.3g}% over {present[a]} runs" for s, a in bad[:5]) or f"lowest share {100 * low:.3g}%"
    return res("ALARM" if bad else "OK", low, "< 0.01", d)


def m10(c):
    claims = [f for f in c.wfind if f.get("claimed_level") is not None and int(f["claimed_level"]) >= 3
              and f.get("verdict") != "pending"]
    decoys = [f for f in c.wfind if f.get("planted_negative") and is_confirmed(f)]
    has_neg = any("planted_negative" in f for f in c.wfind)
    if not claims and not has_neg:
        return res("NO-DATA", detail="no claimed_level >= 3 or planted_negative in the window")
    bad = [f for f in claims if f.get("verdict") == "rejected"
           or (f.get("evidence_level") is not None and int(f["evidence_level"]) < 3)]
    share = len(bad) / len(claims) if claims else None
    who = Counter(str(f.get("agent")) for f in bad)
    d = f"{len(bad)}/{len(claims)} over-claims" + (f" (top: {', '.join(f'{a} {n}' for a, n in who.most_common(3))})"
                                                  if who else "")
    if decoys:
        d += f"; {len(decoys)} decoy(s) confirmed: " + ", ".join(str(f["candidate_id"]) for f in decoys[:3])
    if decoys or (share is not None and share > 0.2):
        return res("ALARM", share, "> 0.2 or any decoy confirmed", d)
    return res("WATCH" if share is not None and share > 0.1 else "OK", share, "> 0.2 or any decoy confirmed", d)


def m11(c):
    if len(c.rounds) < 3:
        return res("NO-DATA", detail="need >= 3 rounds")
    cost, keys = Counter(), defaultdict(set)
    for run in c.runs.values():
        if run.get("round") is not None:
            cost[str(run["round"])] += float(run.get("cost_usd") or 0.0)
    for f in c.findings:
        if is_confirmed(f) and f.get("bug_key") and not f.get("planted_id"):
            keys[c.round_of(f)].add(str(f["bug_key"]))
    pts, cum_c, seen = [], 0.0, set()
    for r in c.rounds:
        cum_c += cost[r]
        seen |= keys.get(r, set())
        if cum_c > 0:
            pts.append((r, math.log2(cum_c), len(seen)))
    pts = [p for p in pts if p[0] in c.last]
    if len(pts) < 3:
        return res("NO-DATA", detail="need >= 3 rounds with cost in the window")
    s = slope([p[1] for p in pts], [p[2] for p in pts])
    if s is None:
        return res("NO-DATA", detail="cumulative cost does not change")
    d = f"{pts[-1][2]} distinct real bugs after {2 ** pts[-1][1]:.4g} spent; {s:.3g} new bugs per doubling"
    return res("ALARM" if s < 0.5 else "WATCH" if s < 1 else "OK", s, "< 0.5 per doubling", d)


def m12(c):
    eff = defaultdict(lambda: [0.0, 0.0, set()])
    for rid in c.wruns:
        run = c.runs[rid]
        if str(run.get("status", "ok")) in FAILED:
            continue
        e = eff[str(run.get("config"))]
        e[0] += len({bkey(f) for f in c.fr.get(rid, []) if is_confirmed(f)})
        e[1] += float(run.get("cost_usd") or 0.0)
        e[2] |= c.families_in(rid)
    rate = {k: v[0] / v[1] for k, v in eff.items() if v[1] > 0 and v[2]}
    mixed = {k: r for k, r in rate.items() if len(eff[k][2]) >= 2}
    single = {k: r for k, r in rate.items() if len(eff[k][2]) == 1}
    if not mixed or not single:
        return res("NO-DATA", detail="need both mixed-family and single-family configs with cost")
    bm, bs = max(mixed, key=mixed.get), max(single, key=single.get)
    ratio = mixed[bm] / single[bs] if single[bs] > 0 else None
    d = f"best mixed {bm} {mixed[bm]:.3g}/unit cost vs best single-family {bs} {single[bs]:.3g}/unit cost"
    return res("ALARM" if mixed[bm] <= single[bs] else "OK", ratio, "mixed/single <= 1", d)


def m13(c):
    runs = [c.runs[r] for r in c.wruns]
    if not any("status" in r for r in runs):
        return res("NO-DATA", detail="no run has a status field")
    bad = [r for r in runs if str(r.get("status", "ok")) in FAILED]
    share = len(bad) / len(runs)
    tot = sum(float(r.get("cost_usd") or 0.0) for r in runs)
    cs = sum(float(r.get("cost_usd") or 0.0) for r in bad) / tot if tot else 0.0
    d = f"{len(bad)}/{len(runs)} runs failed ({', '.join(sorted(Counter(r['status'] for r in bad)))}); " \
        f"cost share {cs:.1%}" if bad else f"0/{len(runs)} runs failed"
    if share > 0.05 or cs > 0.1:
        return res("ALARM", share, "> 0.05 runs or > 0.1 cost", d)
    return res("WATCH" if bad else "OK", share, "> 0.05 runs or > 0.1 cost", d)


def m14(c):
    items = {}
    for f in c.findings:
        if f.get("votes"):
            items[(f["run_id"], f["candidate_id"])] = f
    for f in c.votes:
        if f.get("votes"):
            items[(f.get("run_id"), f.get("candidate_id"))] = f
    win = set(c.last)
    flips, n, per = 0, 0, defaultdict(lambda: [0, 0])
    for f in items.values():
        r = f.get("round", c.runs.get(f.get("run_id"), {}).get("round"))
        if r is not None and win and str(r) not in win:
            continue
        vs = f["votes"]
        real = sum(1 for v in vs if v.get("vote") == "real")
        false = sum(1 for v in vs if v.get("vote") == "false")
        maj = "real" if real > false else "false" if false > real else None
        for v in vs:
            if v.get("initial_vote") is None:
                continue
            fl = int(maj is not None and v["initial_vote"] != v.get("vote") and v.get("vote") == maj)
            flips += fl
            n += 1
            if r is not None:
                per[str(r)][0] += fl
                per[str(r)][1] += 1
    hidden = [f for f in c.wfind if f.get("unique_evidence")
              and any(e not in set(f.get("addressed") or []) for e in f["unique_evidence"])]
    if not n and not any(f.get("unique_evidence") for f in c.wfind):
        return res("NO-DATA", detail="no initial_vote or unique_evidence")
    rate = flips / n if n else None
    rr = sorted(per, key=round_key)
    tr = slope([c.rounds.index(r) if r in c.rounds else i for i, r in enumerate(rr)],
               [per[r][0] / per[r][1] for r in rr]) if len(rr) >= 3 else None
    d = (f"flip rate {flips}/{n} = {rate:.3g}" if n else "no initial votes") + f"; trend {fmt(tr)}/round" \
        + f"; {len(hidden)} finding(s) with unaddressed unique evidence"
    if (rate is not None and rate > 0.2) or hidden:
        return res("ALARM", rate, "> 0.2 or any unaddressed", d)
    return res("WATCH" if tr is not None and tr > 0.02 else "OK", rate, "> 0.2 or any unaddressed", d)


def m15(c):
    present, found = defaultdict(set), defaultdict(set)
    for rid in c.wok:
        run = c.runs[rid]
        planted = {str(p) for p in run.get("planted") or []}
        if not planted:
            continue
        tag = str(run.get("round")) if run.get("round") is not None else rid
        for ag in c.agents_in(rid):
            present[ag] |= {(tag, p) for p in planted}
        for f in c.fr.get(rid, []):
            if is_confirmed(f) and f.get("planted_id") and f.get("agent"):
                found[str(f["agent"])].add((tag, str(f["planted_id"])))
    missed = {a: present[a] - found[a] for a in present if a in c.method}
    same, cross = [], []
    for a, b in itertools.combinations(sorted(missed), 2):
        j = jaccard(missed[a], missed[b])
        if j is not None:
            (same if c.method[a] == c.method[b] else cross).append(j)
    if len(same) < 2 or len(cross) < 2:
        return res("NO-DATA", detail=f"need >= 2 same-method and >= 2 cross-method pairs ({len(same)}, {len(cross)})")
    ms, mc = statistics.fmean(same), statistics.fmean(cross)
    d = f"mean Jaccard of misses: cross-method {mc:.3g} ({len(cross)} pairs), same-method {ms:.3g} ({len(same)} pairs)"
    alarm = mc >= 0.9 * ms if ms > 0 else mc > 0
    return res("ALARM" if alarm else "OK", mc / ms if ms > 0 else None, ">= 0.9 x same-method", d)


RUNNERS = {"M01": m01, "M02": m02, "M03": m03, "M04": m04, "M05": m05, "M06": m06, "M07": m07, "M08": m08,
           "M09": m09, "M10": m10, "M11": m11, "M12": m12, "M13": m13, "M14": m14, "M15": m15}

# ----------------------------------------------------------------------------- monitor command


def run_monitor(findings, runs, votes=(), games=(), K=5, cheap=()):
    c = Ctx(findings, runs, list(votes), list(games), K, cheap)
    out = []
    for cid, cat in CATALOGUE.items():
        r = RUNNERS[cid](c)
        out.append({"id": cid, "pathology": cat["pathology"], **r, "needs": cat["needs"],
                    "remedy": cat["remedy"], "sources": cat["sources"]})
    return out


def cmd_monitor(a):
    if a.list_checks:
        cat = list(CATALOGUE.values())
        if a.json:
            print(json.dumps(cat, indent=2))
            return
        emit(cat, ["id", "pathology", "metric", "alarm"], False, "Population checks")
        for c in cat:
            print(f"{c['id']} needs {'; '.join(c['needs'])}. Remedy: {c['remedy']} [{', '.join(c['sources'])}]")
        print()
        return
    if not a.findings:
        sys.exit("monitor needs FINDINGS.jsonl (or --list-checks)")
    if a.window < 1:
        sys.exit("--window must be >= 1")
    findings = load_findings(a.findings)
    runs = load_runs(a.runs, findings)
    votes = load_any(a.votes) if a.votes else []
    games = load_games(a.games) if a.games else []
    cheap = [x for x in (a.cheap_configs or "").split(",") if x]
    out = run_monitor(findings, runs, votes, games, a.window, cheap)
    counts = Counter(r["status"] for r in out)
    if a.json:
        print(json.dumps({"window": a.window, "counts": dict(counts),
                          "alarms": [r["id"] for r in out if r["status"] == "ALARM"], "checks": out}, indent=2))
    else:
        emit(out, ["id", "pathology", "status", "value", "threshold", "detail"], False,
             f"Population monitor (window K={a.window}; thresholds are heuristics)")
        print(", ".join(f"{counts.get(s, 0)} {s}" for s in ("ALARM", "WATCH", "OK", "NO-DATA")) + "\n")
        for r in out:
            if r["status"] in ("ALARM", "WATCH"):
                print(f"- {r['id']} {r['pathology']} ({r['status']}): {r['remedy']} [{', '.join(r['sources'])}]")
        print()
    if a.fail_on_alarm and counts.get("ALARM"):
        sys.exit(1)

# ----------------------------------------------------------------------------- main


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = p.add_subparsers(dest="cmd", required=True)

    q = sp.add_parser("metagame", help="solve a red-blue or symmetric meta-game")
    q.add_argument("game", help="game file (.json or .yaml)")
    q.add_argument("--current", help="comma-separated current weights (red rows, or players)")
    q.add_argument("--band", default="0.2,0.8", help="success band for disengagement (default 0.2,0.8)")
    q.add_argument("--solver", default="simplex", choices=["simplex", "rmplus"],
                   help="red-blue solver: exact simplex (default) or regret matching+ fallback")
    q.add_argument("--iters", type=int, default=20000, help="regret matching+ iterations")
    q.add_argument("--json", action="store_true", help="machine-readable output")
    q.set_defaults(fn=cmd_metagame)

    q = sp.add_parser("monitor", help="population checks M01-M15")
    q.add_argument("findings", nargs="?", help="findings log (.jsonl)")
    q.add_argument("--runs", help="runs manifest (.jsonl)")
    q.add_argument("--votes", help="court votes (.jsonl, findings rows with a votes list)")
    q.add_argument("--games", help="games log (.jsonl, one red-vs-blue pairing per line)")
    q.add_argument("--window", type=int, default=5, help="K, the number of recent rounds (or runs) to judge")
    q.add_argument("--cheap-configs", dest="cheap_configs", help="comma-separated cheap baseline configs (M06)")
    q.add_argument("--list-checks", dest="list_checks", action="store_true", help="print the check catalogue")
    q.add_argument("--fail-on-alarm", dest="fail_on_alarm", action="store_true", help="exit 1 on any ALARM")
    q.add_argument("--json", action="store_true", help="machine-readable output")
    q.set_defaults(fn=cmd_monitor)

    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
