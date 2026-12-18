#!/usr/bin/env python3
"""Plan-time optimiser for a multi-agent red team: lint the plan, size panels and repeats,
compose the team under a budget and assign models and skills to roles.

Inputs: a team plan (templates/team.schema.json), a candidate pool (examples/pool.example.yaml),
a role-fit table (examples/fit.example.yaml), or the redteam-eval findings and runs logs
(redteam-eval/templates/*.schema.json).

Subcommands
  rules     the lint rule catalogue: id, severities, principles, check, fix, evidence ids
  lint      check a team plan against the rules; exit 1 on any error (or warning with --strict)
  jury      critic-panel size: majority accuracy if independent (binomial) and with a common
            error correlation r (beta-binomial), effective panel size n/(1+(n-1)r), marginal
            gain; or, for a list of critic accuracies, simple vs log-odds weighted majority
  attempts  repeat attempts of one configuration: recall after k attempts when per-bug detection
            probability varies (Beta miss function), fitted from logs or given as --q/--rho;
            when to stop repeating and switch to a different configuration
  compose   budgeted team composition over candidate configurations: cost-ratio greedy, plain
            greedy and partial enumeration on a DR-submodular coverage objective, the best single
            configuration to beat, net-value mode (distorted greedy) and a budget curve
  assign    models and skills to roles: Hungarian assignment (Kuhn-Munkres) with a tier band for
            producers and a different-family rule for reviewers, then skills per slot under a cap

Miss function. Per-bug detection probability Q ~ Beta(alpha, beta) with mean q and intra-class
correlation rho: alpha = q(1/rho - 1), beta = (1 - q)(1/rho - 1). The chance that k independent
attempts all miss is E[(1-Q)^k] = prod_{j<k} (beta + j)/(alpha + beta + j); rho = 0 gives (1-q)^k.

Standard library only; PyYAML is used for .yaml inputs when installed.
"""
from __future__ import annotations

import argparse
import functools
import itertools
import json
import math
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

PRODUCER_ROLES = ("planner", "hunter", "poc-builder", "harness-writer", "modeller", "cartographer")
ROLES = PRODUCER_ROLES + ("verifier", "refuter", "judge", "triage", "blue")
KINDS = ("reasoning", "instruct", "code")
METHODS = ("fuzzing", "static-analysis", "model-checking", "spec-reading", "differential", "symbolic",
           "manual-review", "invariant-monitoring")
DEEP_METHODS = ("model-checking", "spec-reading", "invariant-monitoring")
DEEP_SKILL_WORDS = ("tla", "invariant", "model-check")
SHARES = ("artefacts", "opinions", "full", "none")
AGGREGATIONS = ("union", "weighted", "majority", "unanimous")
RANKINGS = ("elo", "average", "nash-averaging", "alpha-rank")
OVERSEERS = ("independent", "participant", "none")
NONE_FAMILIES = ("none", "", None)
EPS = 1e-12

# ----------------------------------------------------------------------------- I/O and output


def load_any(path):
    if path == "-":  # JSON or YAML on standard input
        text = sys.stdin.read()
        try:
            return json.loads(text)
        except ValueError:
            try:
                import yaml  # type: ignore
            except ImportError:  # pragma: no cover
                sys.exit("PyYAML is needed for YAML input: pip install pyyaml")
            return yaml.safe_load(text)
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as e:
        sys.exit(f"cannot read {path}: {e}")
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


def load_runs(path):
    rows = load_any(path)
    for i, r in enumerate(rows):
        for req in ("run_id", "config"):
            if req not in r:
                sys.exit(f"runs line {i + 1}: missing '{req}'")
    return rows


def is_confirmed(f):
    return f.get("verdict") == "confirmed"


def fmt(x):
    """Three significant digits for floats; lists joined; None as '-'."""
    if x is None:
        return "-"
    if isinstance(x, bool):
        return "yes" if x else "no"
    if isinstance(x, float):
        if math.isinf(x):
            return "inf"
        return f"{x:.3g}"
    if isinstance(x, (list, tuple, set)):
        return ", ".join(fmt(v) for v in x) if x else "-"
    if isinstance(x, dict):
        return ", ".join(f"{k}={fmt(v)}" for k, v in x.items()) if x else "-"
    return str(x).replace("|", "\\|")


def table(rows, cols, title=None):
    """Aligned Markdown table (same layout as orch_metrics.emit, padded columns)."""
    if title:
        print(f"### {title}\n")
    cells = [[fmt(r.get(c)) for c in cols] for r in rows]
    w = [max([len(c)] + [len(row[i]) for row in cells]) for i, c in enumerate(cols)]
    print("| " + " | ".join(c.ljust(w[i]) for i, c in enumerate(cols)) + " |")
    print("|" + "|".join("-" * (w[i] + 2) for i in range(len(cols))) + "|")
    for row in cells:
        print("| " + " | ".join(v.ljust(w[i]) for i, v in enumerate(row)) + " |")
    print()


def emit(rows, cols, as_json, title=None):
    if as_json:
        print(json.dumps(rows, indent=2, default=list))
        return
    table(rows, cols, title)


def dump(obj):
    print(json.dumps(obj, indent=2, default=list))


def num(x, default=None):
    if x is None:
        return default
    try:
        return float(x)
    except (TypeError, ValueError):
        return default

# ----------------------------------------------------------------------------- probability


def beta_params(q, rho):
    """Beta(alpha, beta) with mean q and intra-class correlation rho (0 < rho < 1)."""
    s = 1.0 / rho - 1.0
    return q * s, (1.0 - q) * s


@functools.lru_cache(maxsize=None)
def miss_beta(q, rho, k):
    """E[(1-Q)^k] for Q ~ Beta with mean q and ICC rho: the chance that k attempts all miss."""
    if k <= 0:
        return 1.0
    q = min(max(float(q), 0.0), 1.0)
    if q <= 0.0:
        return 1.0
    if q >= 1.0:
        return 0.0
    if rho is None or rho <= EPS:
        return (1.0 - q) ** k
    if rho >= 1.0 - EPS:
        return 1.0 - q  # Q is 0 or 1: repeats add nothing
    a, b = beta_params(q, rho)
    m = 1.0
    for j in range(k):
        m *= (b + j) / (a + b + j)
    return m


def recall_beta(q, rho, k):
    return 1.0 - miss_beta(q, rho, k)


def n_eff(n, r):
    """Effective number of independent critics among n with common error correlation r."""
    if n <= 0:
        return 0.0
    return n / (1.0 + (n - 1) * max(r, 0.0))


def log_choose(n, x):
    return math.lgamma(n + 1) - math.lgamma(x + 1) - math.lgamma(n - x + 1)


def log_beta_fn(a, b):
    return math.lgamma(a) + math.lgamma(b) - math.lgamma(a + b)


def binom_pmf(n, p):
    if p <= 0.0:
        return [1.0] + [0.0] * n
    if p >= 1.0:
        return [0.0] * n + [1.0]
    return [math.exp(log_choose(n, x) + x * math.log(p) + (n - x) * math.log1p(-p)) for x in range(n + 1)]


def betabinom_pmf(n, p, r):
    """Number of correct votes among n when each critic is right with probability Q ~ Beta(mean p, ICC r)."""
    if r is None or r <= EPS or p <= 0.0 or p >= 1.0:
        return binom_pmf(n, p)
    if r >= 1.0 - EPS:
        return [1.0 - p] + [0.0] * (n - 1) + [p] if n > 0 else [1.0]
    a, b = beta_params(p, r)
    lb = log_beta_fn(a, b)
    return [math.exp(log_choose(n, x) + log_beta_fn(x + a, n - x + b) - lb) for x in range(n + 1)]


def majority_from_pmf(pmf):
    """P(strict majority correct); a tie (even n) counts one half."""
    n = len(pmf) - 1
    acc = 0.0
    for x, pr in enumerate(pmf):
        if 2 * x > n:
            acc += pr
        elif 2 * x == n:
            acc += 0.5 * pr
    return acc


def majority_acc(n, p, r=0.0):
    return majority_from_pmf(betabinom_pmf(n, p, r))


def betacf(a, b, x):
    """Continued fraction for the regularised incomplete beta function (modified Lentz)."""
    tiny = 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = 1.0 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 500):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        d = 1.0 / (d if abs(d) > tiny else tiny)
        c = 1.0 + aa / c
        c = c if abs(c) > tiny else tiny
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        d = 1.0 / (d if abs(d) > tiny else tiny)
        c = 1.0 + aa / c
        c = c if abs(c) > tiny else tiny
        de = d * c
        h *= de
        if abs(de - 1.0) < 3e-14:
            break
    return h


def betainc(a, b, x):
    """Regularised incomplete beta I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    lbt = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log1p(-x)
    if x < (a + 1.0) / (a + b + 2.0):
        return math.exp(lbt) * betacf(a, b, x) / a
    return 1.0 - math.exp(lbt) * betacf(b, a, 1.0 - x) / b


def majority_limit(p, r):
    """Majority accuracy as n grows without bound: P(Q > 1/2) under Beta(mean p, ICC r)."""
    if r is None or r <= EPS:
        return 1.0 if p > 0.5 else (0.5 if p == 0.5 else 0.0)
    if r >= 1.0 - EPS:
        return p
    a, b = beta_params(p, r)
    return 1.0 - betainc(a, b, 0.5)


def clip_p(p):
    return min(max(p, 1e-9), 1.0 - 1e-9)


def panel_accuracies(ps):
    """Exact accuracy of simple and log-odds weighted majority for independent critics (ties = 1/2)."""
    n = len(ps)
    w = [math.log(clip_p(p) / (1.0 - clip_p(p))) for p in ps]
    simple = weighted = 0.0
    for outcome in itertools.product((True, False), repeat=n):
        pr = 1.0
        right = 0
        score = 0.0
        for p, wi, ok in zip(ps, w, outcome):
            pr *= p if ok else 1.0 - p
            if ok:
                right += 1
                score += wi
            else:
                score -= wi
        if 2 * right > n:
            simple += pr
        elif 2 * right == n:
            simple += 0.5 * pr
        if score > 1e-12:
            weighted += pr
        elif abs(score) <= 1e-12:
            weighted += 0.5 * pr
    return {"simple": simple, "weighted": weighted, "weights": w}

# ----------------------------------------------------------------------------- Hungarian


def hungarian(cost):
    """Minimum-cost assignment for a rectangular matrix (Kuhn-Munkres with potentials).

    Returns (assign, total): assign[i] is the column of row i, or -1 when there are more rows
    than columns and row i is left out. Every row (or every column, if fewer) is matched."""
    n0 = len(cost)
    m0 = len(cost[0]) if n0 else 0
    if n0 == 0 or m0 == 0:
        return [-1] * n0, 0.0
    transpose = n0 > m0
    c = [list(col) for col in zip(*cost)] if transpose else cost
    n, m = len(c), len(c[0])
    inf = float("inf")
    u = [0.0] * (n + 1)
    v = [0.0] * (m + 1)
    p = [0] * (m + 1)
    way = [0] * (m + 1)
    for i in range(1, n + 1):
        p[0] = i
        j0 = 0
        minv = [inf] * (m + 1)
        used = [False] * (m + 1)
        while True:
            used[j0] = True
            i0 = p[j0]
            delta = inf
            j1 = 0
            row = c[i0 - 1]
            for j in range(1, m + 1):
                if not used[j]:
                    cur = row[j - 1] - u[i0] - v[j]
                    if cur < minv[j]:
                        minv[j] = cur
                        way[j] = j0
                    if minv[j] < delta:
                        delta = minv[j]
                        j1 = j
            for j in range(m + 1):
                if used[j]:
                    u[p[j]] += delta
                    v[j] -= delta
                else:
                    minv[j] -= delta
            j0 = j1
            if p[j0] == 0:
                break
        while True:
            j1 = way[j0]
            p[j0] = p[j1]
            j0 = j1
            if j0 == 0:
                break
    assign = [-1] * n0
    for j in range(1, m + 1):
        if p[j]:
            if transpose:
                assign[j - 1] = p[j] - 1
            else:
                assign[p[j] - 1] = j - 1
    total = sum(cost[i][j] for i, j in enumerate(assign) if j >= 0)
    return assign, total

# ----------------------------------------------------------------------------- rule catalogue


def _r(id_, levels, principles, check, fix, sources):
    return {"id": id_, "levels": levels, "principles": principles, "check": check, "fix": fix, "sources": sources}


RULES = [
    _r("T00", ["error", "warn"], [],
       "Plan structure: pipelines present, ids unique, units and agent ids resolve, roles, kinds and methods known.",
       "Fix the plan so that it matches templates/team.schema.json.", []),
    _r("T01", ["error", "warn"], [1],
       "budget.baseline_share is missing or below 0.10 (error), or above 0.30 (warn).",
       "Budget a best-single-configuration x k baseline arm at 10-20% of the total.",
       ["tran-kiela-2026", "harshaw-2019", "monkeys-2024"]),
    _r("T02", ["warn"], [13, 14],
       "budget.planted_share is missing or outside 0.05-0.20.",
       "Plant sealed known bugs worth 5-20% of the work to measure recall and calibrate the gate.",
       ["briand-2000", "bohme-2021", "ssr-2025"]),
    _r("T03", ["error"], [9],
       "protocol.isolation_until_submit is not true.",
       "Keep hunters isolated until they submit; share only after independent first passes.",
       ["nemhauser-1978", "lorenz-2011", "diehl-1987"]),
    _r("T04", ["error", "warn"], [11],
       "protocol.aggregation is majority or unanimous (error) or weighted (warn).",
       "Never drop candidates by vote: take the union, let the gate decide; weights only order the queue.",
       ["debate-or-vote-2025", "more-calls-2024", "nitzan-paroush-1982"]),
    _r("T05", ["error"], [18],
       "protocol.acceptance is missing, its gate is below E3, or clean_repro is not true.",
       "Accept only at E3 or above with a clean reproduction outside the agent's environment.",
       ["dgm-2025", "aixcc-sok-2026", "mast-2025"]),
    _r("T06", ["error"], [11],
       "No agent has the role verifier.",
       "Add a centralised verifier (an LLM or a non-LLM gate operator with model and family none).",
       ["scaling-agents-2025", "mast-2025"]),
    _r("T07", ["error", "warn"], [12, 18],
       "Judge or refuter family policy is not different-from-producer, or panel/reviewer families overlap producer families.",
       "Draw judges, refuters and panel critics from families that produced none of the candidates.",
       ["ai-control-2024", "capa-2025"]),
    _r("T08", ["error", "warn"], [6],
       "An agent carries 4-5 skills (warn) or 6 or more (error).",
       "Give each agent 2-3 focused skills; split the role if it needs more.",
       ["skillsbench-2026", "skill-shadowing-2026"]),
    _r("T09", ["warn", "info"], [6],
       "An agent has 6-10 tools (info) or more than 10 (warn).",
       "Trim tools to those the role uses; route rarely used tools through a retriever.",
       ["anytool-2024", "mcpverse-2025"]),
    _r("T10", ["error"], [6],
       "A skill object is self_written but not verified.",
       "Verify self-written skills on planted bugs before use, or drop them.",
       ["skillsbench-2026", "asi-2025", "voyager-2023"]),
    _r("T11", ["error", "warn"], [4],
       "Tier gap between producer agents of one pipeline: 2 or more (error), 1 (warn).",
       "Keep partners in a pipeline comparably strong; move the weaker model to triage or another unit.",
       ["d-cipher-2025", "x-mas-2025", "self-moa-2025"]),
    _r("T12", ["warn"], [2, 7],
       "A deep unit is covered by more than one pipeline, or by none, or its pipeline lacks a modelling method or skill.",
       "Give each deep unit one pipeline with model-checking, spec-reading or invariant-monitoring (or a TLA/invariant skill).",
       ["tran-kiela-2026", "specular-2026"]),
    _r("T13", ["info"], [2],
       "A pipeline covers more than 4 wide units.",
       "Fan out: one pipeline per interface group for wide units.",
       ["scaling-agents-2025"]),
    _r("T14", ["warn"], [3, 7],
       "A pipeline has attempts missing or below 2.",
       "Run at least 2 independent attempts per pipeline; size them with the attempts subcommand.",
       ["cloudflare-audit-2026", "monkeys-2024"]),
    _r("T15", ["warn", "info"], [5],
       "A hunter pipeline lacks a perspective, two pipelines on one product share one (warn), or a product has no boundary-spanning pipeline (info).",
       "Give each pipeline its own reading perspective and add one boundary-spanning pipeline per product.",
       ["basili-1996", "porter-1995"]),
    _r("T16", ["warn"], [7],
       "Hunters use fewer than 2 distinct methods, or one method covers more than 70% of hunters.",
       "Mix methods across hunters (fuzzing, static analysis, model checking, differential, ...).",
       ["knight-1986", "ron-2026", "swarm-testing-2012"]),
    _r("T17", ["warn"], [8, 12],
       "debate_rounds above 1, or the deliberation set is all reasoning models, or it mixes tiers.",
       "Use at most one exchange round; deliberate in same-tier sets that mix model kinds.",
       ["vultrial-2026", "talk-isnt-cheap-2025", "x-mas-2025", "econ-2025", "self-moa-2025"]),
    _r("T18", ["warn", "info"], [9],
       "share is opinions or full (warn); cells.size_max above 4 or cross_links above 0.15 (info, tune empirically).",
       "Share artefacts, not opinions; keep cells small and sparsely linked, then tune on your own logs.",
       ["lorenz-2011", "benchform-2025", "lazer-2007", "fang-2010", "mason-2012"]),
    _r("T19", ["warn"], [10],
       "Pipelines declare 2 or more distinct views but hidden_profile_listing is not true.",
       "Have each agent list facts only its view knows before any merge (hidden-profile listing).",
       ["stasser-1985", "lu-2012"]),
    _r("T20", ["error", "warn"], [11, 12],
       "Panel has under 2 families (error); its last member adds under 0.2 effective critics, or assumed accuracy is below 0.5 (warn).",
       "Use 2+ families and size the panel with the jury subcommand; below 0.5 accuracy, more votes hurt.",
       ["clemen-winkler-1985", "ladha-1992", "correlated-errors-2025", "more-calls-2024"]),
    _r("T21", ["warn"], [15],
       "With competition: ranking elo/average, no hall of fame, no success band, overseer not independent, or deep_target_cells outside 1-3.",
       "Rank by Nash averaging, keep a hall of fame, set a success band, use an independent overseer and 1-3 deep cells.",
       ["nash-averaging-2018", "rosin-belew-1997", "virulence-2004", "teamb-1976", "fullerton-mcafee-1999",
        "terwiesch-xu-2008"]),
    _r("T22", ["warn"], [16],
       "online is missing, its selector is none, or exploration_floor is below 0.05.",
       "Reallocate online with Thompson sampling and keep an exploration floor of at least 0.05.",
       ["pilot-2025", "thompson-tutorial-2018"]),
    _r("T23", ["error"], [18],
       "logging.findings or logging.runs is missing.",
       "Log findings and runs (redteam-eval schemas): no credit, recall or baseline without logs.",
       []),
    _r("T24", ["warn"], [7],
       "More than 5 hunter agents (across pipelines) cover one unit.",
       "Cap hunters per unit at 5; spend the rest on other units or other methods.",
       ["diversity-collapse-2026", "macnet-2024"]),
    _r("T25", ["info"], [6],
       "An agent has a persona but neither a method nor a perspective.",
       "Give the agent a concrete method or a reading perspective; a persona alone adds little.",
       ["machinesom-2023"]),
    _r("T26", ["warn"], [],
       "Pipeline budgets sum to more than total x (1 - baseline_share).",
       "Cut pipeline budgets so that the baseline arm keeps its share.",
       []),
    _r("T27", ["warn"], [17],
       "evaluation.heldout_split is not true.",
       "Tune prompts, skills and team on one split and report on a held-out split.",
       ["archon-2024", "gepa-2025", "agentflow-2026"]),
    _r("T28", ["info"], [7],
       "All producers and all panel members share one family.",
       "Add a second family for review or production: same-family errors are correlated.",
       ["correlated-errors-2025", "knight-1986"]),
]
RULE_BY_ID = {r["id"]: r for r in RULES}


def cmd_rules(a):
    if a.json:
        dump(RULES)
        return
    rows = [dict(r, levels=", ".join(r["levels"]), principles=", ".join(f"P{p}" for p in r["principles"]),
                 sources=", ".join(r["sources"]) or "operational") for r in RULES]
    table(rows, ["id", "levels", "principles", "check", "fix", "sources"], "Lint rules")

# ----------------------------------------------------------------------------- lint


def skill_entries(agent):
    out = []
    for s in agent.get("skills") or []:
        if isinstance(s, str):
            out.append({"name": s})
        elif isinstance(s, dict):
            out.append(dict(s, name=str(s.get("name", "?"))))
    return out


def family_of(agent):
    f = agent.get("family")
    return None if f in NONE_FAMILIES else str(f)


def shown(v):
    return "not set" if v is None else repr(v)


def gate_level(g):
    if g is None:
        return None
    s = str(g).strip().upper().lstrip("E")
    try:
        return int(s)
    except ValueError:
        return None


def panel_members(panel):
    """Panel size and per-member family list (families given per member or as a distinct set)."""
    fams = [str(f) for f in (panel.get("families") or [])]
    size = int(panel.get("size") or len(fams) or 0)
    return size, fams


class Hits:
    def __init__(self):
        self.rows = []

    def add(self, rule, severity, where, message, fix=None):
        r = RULE_BY_ID[rule]
        assert severity in r["levels"], (rule, severity)
        self.rows.append({"rule": rule, "severity": severity, "where": where, "message": message,
                          "fix": fix or r["fix"], "sources": list(r["sources"])})


def lint_team(team, assume_r=0.3):
    h = Hits()
    if not isinstance(team, dict):
        h.add("T00", "error", "plan", "the plan is not a mapping")
        return h.rows, {}
    budget = team.get("budget") or {}
    protocol = team.get("protocol") or {}
    review = team.get("review") or {}
    units = {}
    for u in team.get("units") or []:
        if u.get("id") in units:
            h.add("T00", "error", str(u.get("id")), "duplicate unit id")
        units[u.get("id")] = u
    pipes = team.get("pipelines") or []
    if not pipes:
        h.add("T00", "error", "plan", "no pipelines")
    agents = []  # (agent, pipeline or None)
    seen_p, seen_a = set(), set()
    for p in pipes:
        pid = p.get("id")
        if pid in seen_p:
            h.add("T00", "error", str(pid), "duplicate pipeline id")
        seen_p.add(pid)
        for uid in p.get("units") or []:
            if uid not in units:
                h.add("T00", "warn", str(pid), f"unit '{uid}' is not declared under units")
        for ag in p.get("agents") or []:
            agents.append((ag, p))
    for ag in team.get("agents") or []:
        agents.append((ag, None))
    by_id = {}
    for ag, p in agents:
        aid = ag.get("id")
        if aid in seen_a:
            h.add("T00", "error", str(aid), "duplicate agent id")
        seen_a.add(aid)
        by_id[aid] = (ag, p)
        if not ag.get("role"):
            h.add("T00", "error", str(aid), "agent has no role")
        elif ag["role"] not in ROLES:
            h.add("T00", "warn", str(aid), f"unknown role '{ag['role']}'")
        if ag.get("kind") and ag["kind"] not in KINDS:
            h.add("T00", "warn", str(aid), f"unknown kind '{ag['kind']}'")
        if ag.get("method") and ag["method"] not in METHODS:
            h.add("T00", "warn", str(aid), f"unknown method '{ag['method']}'")
    producers = [(ag, p) for ag, p in agents if ag.get("role") in PRODUCER_ROLES]
    hunters = [(ag, p) for ag, p in agents if ag.get("role") == "hunter"]
    prod_fams = {family_of(ag) for ag, _ in producers} - {None}

    # T01, T02, T26: budget
    total = num(budget.get("total"))
    bs = num(budget.get("baseline_share"))
    if bs is None:
        h.add("T01", "error", "budget", "baseline_share is missing")
    elif bs < 0.10:
        h.add("T01", "error", "budget", f"baseline_share {bs:g} is below 0.10")
    elif bs > 0.30:
        h.add("T01", "warn", "budget", f"baseline_share {bs:g} is above 0.30: the team arm is starved")
    ps_ = num(budget.get("planted_share"))
    if ps_ is None or not 0.05 <= ps_ <= 0.20:
        h.add("T02", "warn", "budget", "planted_share is missing" if ps_ is None
              else f"planted_share {ps_:g} is outside 0.05-0.20")
    pipe_budget = sum(num(p.get("budget"), 0.0) for p in pipes)
    if total is not None and pipe_budget > total * (1.0 - (bs or 0.0)) + 1e-9:
        h.add("T26", "warn", "budget", f"pipeline budgets sum to {pipe_budget:g}, above {total * (1 - (bs or 0)):g} "
              f"= total x (1 - baseline_share)")

    # T03, T04, T05
    if protocol.get("isolation_until_submit") is not True:
        h.add("T03", "error", "protocol", "isolation_until_submit is not true")
    agg = protocol.get("aggregation")
    if agg in ("majority", "unanimous"):
        h.add("T04", "error", "protocol", f"aggregation '{agg}' drops candidates by vote")
    elif agg == "weighted":
        h.add("T04", "warn", "protocol", "aggregation 'weighted': use weights only to order the gate queue")
    elif agg is None:
        h.add("T04", "warn", "protocol", "aggregation is not set; use union")
    acc = protocol.get("acceptance")
    if not isinstance(acc, dict):
        h.add("T05", "error", "protocol", "acceptance is missing")
        acc = {}
    else:
        gl = gate_level(acc.get("gate"))
        if gl is None or gl < 3:
            h.add("T05", "error", "protocol.acceptance", f"gate {acc.get('gate')!r} is below E3")
        if acc.get("clean_repro") is not True:
            h.add("T05", "error", "protocol.acceptance", "clean_repro is not true")

    # T06
    if not any(ag.get("role") == "verifier" for ag, _ in agents):
        h.add("T06", "error", "agents", "no agent has role verifier")

    # T07
    if acc.get("judge_family_policy") != "different-from-producer":
        h.add("T07", "error", "protocol.acceptance", "judge_family_policy is "
              f"{acc.get('judge_family_policy')!r}, not different-from-producer")
    if review.get("refuter_family_policy") != "different-from-producer":
        h.add("T07", "error", "review", "refuter_family_policy is "
              f"{review.get('refuter_family_policy')!r}, not different-from-producer")
    panel = review.get("panel") or {}
    psize, pfams = panel_members(panel)
    pset = set(pfams)
    if pset and prod_fams:
        both = sorted(pset & prod_fams)
        if both and pset <= prod_fams:
            h.add("T07", "error", "review.panel", f"every panel family ({', '.join(sorted(pset))}) also produces candidates")
        elif both:
            h.add("T07", "warn", "review.panel", f"panel family {', '.join(both)} also produces candidates")
    for ag, p in agents:
        if ag.get("role") in ("judge", "refuter") and family_of(ag) in prod_fams:
            h.add("T07", "warn", str(ag.get("id")), f"{ag['role']} is from family {family_of(ag)}, which produces candidates")

    # T08, T09, T10, T25: per agent
    for ag, p in agents:
        aid = str(ag.get("id"))
        sk = skill_entries(ag)
        if len(sk) >= 6:
            h.add("T08", "error", aid, f"{len(sk)} skills")
        elif len(sk) >= 4:
            h.add("T08", "warn", aid, f"{len(sk)} skills")
        tools = ag.get("tools")
        nt = len(tools) if isinstance(tools, list) else int(num(tools, 0))
        if nt > 10:
            h.add("T09", "warn", aid, f"{nt} tools")
        elif nt >= 6:
            h.add("T09", "info", aid, f"{nt} tools")
        for s in sk:
            if s.get("self_written") is True and s.get("verified") is not True:
                h.add("T10", "error", aid, f"skill '{s['name']}' is self-written and not verified")
        persp = ag.get("perspective") or (p or {}).get("perspective")
        if ag.get("persona") and not ag.get("method") and not persp:
            h.add("T25", "info", aid, "persona without a method or perspective")

    # T11, T13, T14: per pipeline
    for p in pipes:
        pid = str(p.get("id"))
        tiers = [num(ag.get("tier")) for ag in p.get("agents") or []
                 if ag.get("role") in PRODUCER_ROLES and num(ag.get("tier")) is not None]
        if tiers:
            gap = max(tiers) - min(tiers)
            if gap >= 2:
                h.add("T11", "error", pid, f"producer tiers span {min(tiers):g}-{max(tiers):g} (gap {gap:g})")
            elif gap >= 1:
                h.add("T11", "warn", pid, f"producer tiers span {min(tiers):g}-{max(tiers):g} (gap {gap:g})")
        wide = [u for u in p.get("units") or [] if (units.get(u) or {}).get("kind") == "wide"]
        if len(wide) > 4:
            h.add("T13", "info", pid, f"covers {len(wide)} wide units")
        att = num(p.get("attempts"))
        if att is None or att < 2:
            h.add("T14", "warn", pid, "attempts is missing" if att is None else f"attempts {att:g} is below 2")

    # T12, T24: per unit
    covering = defaultdict(list)
    for p in pipes:
        for uid in p.get("units") or []:
            covering[uid].append(p)
    for uid, u in units.items():
        cov = covering.get(uid, [])
        if u.get("kind") == "deep":
            if not cov:
                h.add("T12", "warn", str(uid), "deep unit is not covered by any pipeline")
            elif len(cov) > 1:
                h.add("T12", "warn", str(uid), f"deep unit is covered by {len(cov)} pipelines: "
                      + ", ".join(str(p.get("id")) for p in cov))
            for p in cov:
                ags = p.get("agents") or []
                ok = any(ag.get("method") in DEEP_METHODS for ag in ags) or any(
                    any(w in s["name"].lower() for w in DEEP_SKILL_WORDS) for ag in ags for s in skill_entries(ag))
                if not ok:
                    h.add("T12", "warn", str(p.get("id")), f"deep unit '{uid}' has no modelling method or skill")
        nh = sum(1 for p in cov for ag in p.get("agents") or [] if ag.get("role") == "hunter")
        if nh > 5:
            h.add("T24", "warn", str(uid), f"{nh} hunter agents cover this unit")

    # T15: perspectives
    persp_by_product = defaultdict(lambda: defaultdict(list))
    products = set()
    spanning = set()
    for p in pipes:
        prods = {(units.get(uid) or {}).get("product") for uid in p.get("units") or []} - {None}
        products |= prods
        if p.get("boundary_spanning") is True:
            spanning |= prods
        has_hunter = any(ag.get("role") == "hunter" for ag in p.get("agents") or [])
        if has_hunter and not p.get("perspective"):
            h.add("T15", "warn", str(p.get("id")), "hunter pipeline has no perspective")
        if p.get("perspective"):
            for pr in prods:
                persp_by_product[pr][str(p["perspective"]).strip().lower()].append(str(p.get("id")))
    for pr, d in persp_by_product.items():
        for persp, pids in d.items():
            if len(pids) > 1:
                h.add("T15", "warn", ", ".join(pids), f"pipelines on {pr} share the perspective '{persp}'")
    for pr in sorted(products - spanning):
        h.add("T15", "info", str(pr), "no boundary-spanning pipeline for this product")

    # T16: hunter methods
    meths = Counter(ag.get("method") for ag, _ in hunters if ag.get("method"))
    if hunters:
        if len(meths) < 2:
            h.add("T16", "warn", "hunters", f"hunters use {len(meths)} distinct method(s)")
        elif meths.most_common(1)[0][1] / len(hunters) > 0.70:
            m, c = meths.most_common(1)[0]
            h.add("T16", "warn", "hunters", f"{m} covers {c} of {len(hunters)} hunters")

    # T17: deliberation
    dr = num(protocol.get("debate_rounds"), 0.0)
    if dr > 1:
        h.add("T17", "warn", "protocol", f"debate_rounds {dr:g} is above 1",
              "Use at most one exchange round (vultrial-2026, talk-isnt-cheap-2025).")
    dset = []
    for aid in protocol.get("deliberation") or []:
        if aid not in by_id:
            h.add("T00", "warn", "protocol.deliberation", f"agent '{aid}' is not defined")
        else:
            dset.append(by_id[aid][0])
    if len(dset) >= 2:
        if all(ag.get("kind") == "reasoning" for ag in dset):
            h.add("T17", "warn", "protocol.deliberation", "every deliberating agent is a reasoning model",
                  "Mix model kinds in the deliberation set (x-mas-2025).")
        dt = {num(ag.get("tier")) for ag in dset} - {None}
        if len(dt) > 1:
            h.add("T17", "warn", "protocol.deliberation", "deliberation set mixes tiers "
                  + ", ".join(f"{t:g}" for t in sorted(dt)), "Deliberate only among same-tier agents (econ-2025, self-moa-2025).")

    # T18, T19
    share = protocol.get("share")
    if share in ("opinions", "full"):
        h.add("T18", "warn", "protocol", f"share '{share}' spreads opinions before independent work ends")
    cells = protocol.get("cells") or {}
    if num(cells.get("size_max"), 0) > 4 or num(cells.get("cross_links"), 0) > 0.15:
        h.add("T18", "info", "protocol.cells", f"size_max {cells.get('size_max')}, cross_links {cells.get('cross_links')}: "
              "tune empirically (one human experiment favoured dense networks)")
    views = {p.get("view") for p in pipes} - {None}
    if len(views) >= 2 and protocol.get("hidden_profile_listing") is not True:
        h.add("T19", "warn", "protocol", f"{len(views)} distinct views but hidden_profile_listing is not true")

    # T20: review panel
    r = num(panel.get("assumed_error_correlation"))
    r_used = assume_r if r is None else r
    if len(pset) < 2:
        h.add("T20", "error", "review.panel", "no review panel" if not panel
              else f"panel has {len(pset)} distinct famil{'y' if len(pset) == 1 else 'ies'}")
    if psize >= 2:
        gain = n_eff(psize, r_used) - n_eff(psize - 1, r_used)
        if gain < 0.2:
            h.add("T20", "warn", "review.panel", f"member {psize} adds {gain:.3g} effective critics at r = {r_used:g}")
    pacc = num(panel.get("assumed_accuracy"))
    if pacc is not None and pacc < 0.5:
        h.add("T20", "warn", "review.panel", f"assumed_accuracy {pacc:g} is below 0.5: more votes make majority decisions worse")

    # T21: competition
    comp = team.get("competition")
    if isinstance(comp, dict):
        if comp.get("ranking") in ("elo", "average") or not comp.get("ranking"):
            h.add("T21", "warn", "competition", f"ranking {shown(comp.get('ranking'))}: intransitive results distort it",
                  "Rank by Nash averaging (nash-averaging-2018).")
        if (comp.get("archive") or {}).get("hall_of_fame") is not True:
            h.add("T21", "warn", "competition.archive", "no hall of fame", "Keep a hall of fame (rosin-belew-1997).")
        if not comp.get("success_band"):
            h.add("T21", "warn", "competition", "success_band is missing",
                  "Keep targets inside a success band such as [0.2, 0.8] (virulence-2004).")
        if comp.get("overseer") != "independent":
            h.add("T21", "warn", "competition", f"overseer is {shown(comp.get('overseer'))}",
                  "Use an overseer independent of the competing cells (teamb-1976).")
        dtc = num(comp.get("deep_target_cells"))
        if dtc is None or not 1 <= dtc <= 3:
            h.add("T21", "warn", "competition", "deep_target_cells is not set" if dtc is None
                  else f"deep_target_cells {dtc:g} is outside 1-3",
                  "Put 1-3 cells on each deep target (fullerton-mcafee-1999, terwiesch-xu-2008).")

    # T22, T23, T27, T28
    online = team.get("online")
    if not isinstance(online, dict):
        h.add("T22", "warn", "online", "no online reallocation")
    else:
        if online.get("selector") in (None, "none"):
            h.add("T22", "warn", "online", "selector is none")
        fl = num(online.get("exploration_floor"))
        if fl is None or fl < 0.05:
            h.add("T22", "warn", "online", "exploration_floor is not set" if fl is None
                  else f"exploration_floor {fl:g} is below 0.05")
    logging_ = team.get("logging") or {}
    missing = [k for k in ("findings", "runs") if not logging_.get(k)]
    if missing:
        h.add("T23", "error", "logging", "missing " + " and ".join(f"logging.{k}" for k in missing))
    if (team.get("evaluation") or {}).get("heldout_split") is not True:
        h.add("T27", "warn", "evaluation", "heldout_split is not true")
    all_fams = prod_fams | pset
    if prod_fams and len(all_fams) == 1:
        h.add("T28", "info", "plan", f"producers and panel are all family {next(iter(all_fams))}")

    # summary
    fams = sorted({family_of(ag) for ag, _ in agents} - {None})
    tiers = sorted({num(ag.get("tier")) for ag, _ in agents} - {None})
    sumry = {
        "name": team.get("name"),
        "pipelines": len(pipes),
        "agents": len(agents),
        "families": fams,
        "methods": sorted({ag.get("method") for ag, _ in agents} - {None}),
        "tiers": [int(t) if t == int(t) else t for t in tiers],
        "total_attempts": int(sum(num(p.get("attempts"), 1.0) for p in pipes)),
        "panel_n": psize,
        "panel_families": sorted(pset),
        "panel_r": r_used,
        "panel_n_eff": n_eff(psize, r_used),
        "budget": {
            "total": total,
            "baseline": total * bs if total is not None and bs is not None else None,
            "planted": total * ps_ if total is not None and ps_ is not None else None,
            "pipelines": pipe_budget,
            "unallocated": total - pipe_budget - (total * bs if bs else 0.0) if total is not None else None,
        },
    }
    order = {"error": 0, "warn": 1, "info": 2}
    rows = sorted(h.rows, key=lambda x: (order[x["severity"]], x["rule"]))
    return rows, sumry


def lint_exit(rows, strict=False):
    sev = {r["severity"] for r in rows}
    return 1 if "error" in sev or (strict and "warn" in sev) else 0


def cmd_lint(a):
    team = load_any(a.team)
    rows, s = lint_team(team, a.assume_r)
    code = lint_exit(rows, a.strict)
    counts = {k: sum(1 for r in rows if r["severity"] == k) for k in ("error", "warn", "info")}
    if a.json:
        dump({"file": a.team, "hits": rows, "counts": counts, "summary": s, "exit": code})
        sys.exit(code)
    if rows:
        table([dict(r, sources=", ".join(r["sources"]) or "operational") for r in rows],
              ["rule", "severity", "where", "message", "fix", "sources"], f"Lint: {a.team}")
    else:
        print(f"### Lint: {a.team}\n\nNo findings.\n")
    if s:
        b = s["budget"]
        srows = [
            {"item": "pipelines", "value": s["pipelines"]},
            {"item": "agents", "value": s["agents"]},
            {"item": "families", "value": s["families"]},
            {"item": "methods", "value": s["methods"]},
            {"item": "tiers", "value": s["tiers"]},
            {"item": "total attempts", "value": s["total_attempts"]},
            {"item": "panel n (families)", "value": f"{s['panel_n']} ({fmt(s['panel_families'])})"},
            {"item": "panel n_eff = n/(1+(n-1)r)", "value": f"{s['panel_n_eff']:.3g} at r = {s['panel_r']:g}"},
            {"item": "budget total", "value": b["total"]},
            {"item": "baseline arm", "value": b["baseline"]},
            {"item": "planted-bug calibration", "value": b["planted"]},
            {"item": "pipeline budgets", "value": b["pipelines"]},
            {"item": "unallocated (total - baseline - pipelines)", "value": b["unallocated"]},
        ]
        table(srows, ["item", "value"], "Plan summary")
    print(f"{counts['error']} error(s), {counts['warn']} warning(s), {counts['info']} info; exit {code}"
          + (" (--strict)" if a.strict else ""))
    sys.exit(code)

# ----------------------------------------------------------------------------- jury


def jury_table(p, r, n_max=15, min_gain=0.01):
    rows = []
    prev = prev_i = None
    for n in range(1, max(n_max, 1) + 1, 2):
        ac, ai = majority_acc(n, p, r), majority_acc(n, p, 0.0)
        rows.append({"n": n, "acc_independent": ai, "acc_correlated": ac, "n_eff": n_eff(n, r),
                     "gain": None if prev is None else ac - prev,
                     "gain_independent": None if prev_i is None else ai - prev_i})
        prev, prev_i = ac, ai
    rec = None
    for row in rows:
        nxt = majority_acc(row["n"] + 2, p, r) - row["acc_correlated"]
        if nxt < min_gain:
            rec = row["n"]
            break
    return rows, rec


def cmd_jury(a):
    try:
        ps = [float(x) for x in str(a.p).split(",") if x.strip()]
    except ValueError:
        sys.exit("--p takes a number or a comma-separated list of numbers")
    if not ps or any(not 0.0 < x < 1.0 for x in ps):
        sys.exit("--p values must lie strictly between 0 and 1")
    r = a.r or 0.0
    if not 0.0 <= r < 1.0:
        sys.exit("--r must lie in [0, 1)")
    if len(ps) == 1:
        p = ps[0]
        rows, rec = jury_table(p, r, a.n_max, a.min_gain)
        warns = []
        if p < 0.5:
            warns.append("p < 0.5: adding voters lowers majority accuracy (ladha-1992, more-calls-2024); "
                         "fix the critics or use the gate instead of a vote")
        elif p == 0.5:
            warns.append("p = 0.5: votes carry no information")
        ceiling = math.inf if r <= EPS else 1.0 / r
        limit = majority_limit(p, r)
        out = {"mode": "homogeneous", "p": p, "r": r, "min_gain": a.min_gain, "rows": rows,
               "recommend_n": rec, "n_eff_ceiling": None if math.isinf(ceiling) else ceiling,
               "accuracy_limit": limit, "warnings": warns,
               "sources": ["ladha-1992", "clemen-winkler-1985", "correlated-errors-2025", "more-calls-2024"]}
        if a.json:
            dump(out)
            return
        table(rows, ["n", "acc_independent", "acc_correlated", "n_eff", "gain", "gain_independent"],
              f"Majority accuracy, critic accuracy p = {p:g}, error correlation r = {r:g}")
        if rec is None:
            print(f"Recommendation: every step up to n = {rows[-1]['n']} still gains at least {a.min_gain:g}; "
                  "raise --n-max.")
        else:
            print(f"Recommendation: n = {rec} (the next two critics add less than {a.min_gain:g} accuracy).")
        print(f"Effective panel size ceiling 1/r = {fmt(ceiling)}; majority accuracy limit as n grows = {limit:.3g}.")
        for w in warns:
            print("WARNING: " + w)
        print("Sources: ladha-1992 (correlated votes), clemen-winkler-1985 (n_eff), correlated-errors-2025, more-calls-2024.")
        return
    if len(ps) > 16:
        sys.exit("exact enumeration supports at most 16 critics")
    res = panel_accuracies(ps)
    best = max(ps)
    critics = [{"critic": i + 1, "p": p, "weight": w} for i, (p, w) in enumerate(zip(ps, res["weights"]))]
    rules = [{"rule": "best single critic", "accuracy": best},
             {"rule": "simple majority", "accuracy": res["simple"]},
             {"rule": "log-odds weighted majority", "accuracy": res["weighted"]}]
    note = ("Critics are assumed independent; weights ln(p/(1-p)) are optimal for independent critics "
            "(nitzan-paroush-1982). Ties count one half.")
    if a.json:
        dump({"mode": "heterogeneous", "p": ps, "critics": critics, "rules": rules, "note": note,
              "ignored_r": r if r > 0 else None, "sources": ["nitzan-paroush-1982"]})
        return
    table(critics, ["critic", "p", "weight"], "Critics and log-odds weights")
    table(rules, ["rule", "accuracy"], "Panel accuracy (exact enumeration)")
    print(note)
    if r > 0:
        print("Note: --r is ignored for a list of accuracies.")

# ----------------------------------------------------------------------------- attempts


def fit_attempts(findings, runs, config):
    """Fit mean q and ICC rho of per-bug detection from planted bugs; each run of config is one attempt."""
    runs_c = [r for r in runs if str(r.get("config")) == str(config)]
    if not runs_c:
        sys.exit(f"no runs with config '{config}'")
    ids = {r["run_id"] for r in runs_c}
    hit = defaultdict(set)  # planted id -> runs that confirmed it
    for f in findings:
        if f.get("run_id") in ids and is_confirmed(f) and f.get("planted_id"):
            hit[str(f["planted_id"])].add(f["run_id"])
    present = defaultdict(set)
    for r in runs_c:
        for b in r.get("planted") or []:
            present[str(b)].add(r["run_id"])
    if not present:
        sys.exit(f"runs of config '{config}' list no planted bugs")
    bugs = []
    for b, rs in sorted(present.items()):
        h_b = len(hit.get(b, set()) & rs)
        bugs.append({"bug": b, "R": len(rs), "h": h_b, "p": h_b / len(rs)})
    sum_h = sum(x["h"] for x in bugs)
    sum_r = sum(x["R"] for x in bugs)
    q = sum_h / sum_r
    rbar = len(bugs) / sum(1.0 / x["R"] for x in bugs)
    rho = None
    if rbar >= 2 and len(bugs) >= 2 and 0 < q < 1:
        var = statistics.variance([x["p"] for x in bugs])
        rho = (var / (q * (1 - q)) - 1.0 / rbar) / (1.0 - 1.0 / rbar)
        rho = min(max(rho, 0.0), 0.99)
    elif 0 < q < 1 and rbar >= 2:
        rho = 0.0
    return {"config": config, "runs": len(runs_c), "bugs": len(bugs), "q": q, "rho": rho, "R_harmonic": rbar,
            "per_bug": bugs}


def attempts_needed(q, rho, target, cap=100000):
    if q <= 0:
        return None
    if rho is None or rho <= EPS:
        if q >= 1:
            return 1
        return math.ceil(math.log(1 - target) / math.log(1 - q)) if target < 1 else None
    if rho >= 1 - EPS:
        return 1 if q >= target else None
    a, b = beta_params(q, rho)
    m = 1.0
    for j in range(cap):
        m *= (b + j) / (a + b + j)
        if 1 - m >= target:
            return j + 1
    return None


def attempts_table(q, rho, max_k=20, cost=1.0, min_gain=0.01, alt=None):
    rows = []
    for k in range(1, max_k + 1):
        rc, ri = recall_beta(q, rho, k), recall_beta(q, 0.0, k)
        gain = rc - recall_beta(q, rho, k - 1)
        rows.append({"k": k, "recall": rc, "recall_independent": ri, "gain": gain, "cost": k * cost,
                     "gain_per_cost": gain / cost if cost > 0 else None})
    rec, reason = max_k, f"every attempt up to k = {max_k} still clears the thresholds; raise --max-k"
    for k in range(1, max_k + 1):
        nxt = recall_beta(q, rho, k + 1) - recall_beta(q, rho, k)
        if nxt < min_gain:
            rec, reason = k, f"attempt {k + 1} adds {nxt:.3g} recall, below --min-gain {min_gain:g}"
            break
        if alt is not None and cost > 0 and nxt / cost < alt:
            rec, reason = k, (f"attempt {k + 1} adds {nxt / cost:.3g} recall per cost unit, below the alternative's "
                              f"{alt:g}: switch to a different configuration")
            break
    return rows, rec, reason


def cmd_attempts(a):
    fit = None
    if a.findings or a.runs or a.config:
        if not (a.findings and a.runs and a.config):
            sys.exit("fitting from logs needs --findings, --runs and --config")
        fit = fit_attempts(load_findings(a.findings), load_runs(a.runs), a.config)
        q = fit["q"] if a.q is None else a.q
        rho = a.rho if a.rho is not None else fit["rho"]
        if rho is None:
            sys.exit(f"cannot fit rho: harmonic mean of runs per planted bug is {fit['R_harmonic']:.3g} (< 2) "
                     "or q is 0 or 1; give --rho")
    else:
        if a.q is None or a.rho is None:
            sys.exit("give --q and --rho, or --findings, --runs and --config")
        q, rho = a.q, a.rho
    if not 0.0 < q < 1.0 or not 0.0 <= rho < 1.0:
        sys.exit("q must lie in (0, 1) and rho in [0, 1)")
    cost = a.cost_per_attempt if a.cost_per_attempt is not None else 1.0
    rows, rec, reason = attempts_table(q, rho, a.max_k, cost, a.min_gain, a.alt_gain_per_cost)
    need = {f"{int(t * 100)}%": attempts_needed(q, rho, t) for t in (0.5, 0.8, 0.9)}
    need_i = {f"{int(t * 100)}%": attempts_needed(q, 0.0, t) for t in (0.5, 0.8, 0.9)}
    out = {"q": q, "rho": rho, "cost_per_attempt": cost, "cost_unit": "given" if a.cost_per_attempt else "attempt",
           "rows": rows, "recommend_k": rec, "reason": reason, "attempts_for_recall": need,
           "attempts_for_recall_independent": need_i, "fit": fit,
           "sources": ["monkeys-2024", "monkeys-power-2025"]}
    if a.json:
        dump(out)
        return
    if fit:
        print(f"Fitted from {fit['runs']} runs of '{fit['config']}' over {fit['bugs']} planted bugs: "
              f"q = {fit['q']:.3g}, rho = {fmt(fit['rho'])} (harmonic mean runs per bug {fit['R_harmonic']:.3g}).\n")
    table(rows, ["k", "recall", "recall_independent", "gain", "cost", "gain_per_cost"],
          f"Recall after k attempts, q = {q:.3g}, rho = {rho:.3g}")
    print(f"Recommendation: k = {rec} ({reason}).")
    def show(v):
        return "over 100000" if v is None else str(v)
    print("Attempts for 50% / 80% / 90% recall: "
          + " / ".join(show(v) for v in need.values()) + " (correlated); "
          + " / ".join(show(v) for v in need_i.values()) + " (independent).")
    print("Per-bug detectability varies (Beta, ICC rho), so recall grows slowly after the first attempts: "
          "repeat the best single agent while gains clear the bar, then diversify (monkeys-2024, monkeys-power-2025).")

# ----------------------------------------------------------------------------- compose


class Pool:
    def __init__(self, spec, budget=None):
        if not isinstance(spec, dict):
            sys.exit("pool: expected a mapping")
        self.budget = float(budget if budget is not None else spec.get("budget", 0.0))
        self.cells = []
        for c in spec.get("cells") or []:
            self.cells.append({"id": str(c["id"]), "prior": float(c.get("prior", 1.0)), "value": float(c.get("value", 1.0))})
        ids = {c["id"] for c in self.cells}
        self.cands = []
        for c in spec.get("candidates") or []:
            det = {str(k): float(v) for k, v in (c.get("detect") or {}).items()}
            bad = sorted(set(det) - ids)
            if bad:
                sys.exit(f"candidate {c.get('id')}: unknown cell(s) {', '.join(bad)}")
            if float(c.get("cost", 0)) <= 0:
                sys.exit(f"candidate {c.get('id')}: cost must be positive")
            self.cands.append({"id": str(c["id"]), "cost": float(c["cost"]), "max_copies": int(c.get("max_copies", 1)),
                               "groups": [str(g) for g in c.get("groups") or []], "rho": float(c.get("rho", 0.0)),
                               "detect": det})
        if not self.cands or not self.cells:
            sys.exit("pool: needs cells and candidates")
        self.quotas = {str(k): int(v) for k, v in (spec.get("quotas") or {}).items()}
        self.n = len(self.cands)

    def miss(self, i, cell, k):
        c = self.cands[i]
        return miss_beta(c["detect"].get(cell, 0.0), c["rho"], k)

    def p_find(self, counts):
        out = {}
        for cell in self.cells:
            m = 1.0
            for i, k in enumerate(counts):
                if k:
                    m *= self.miss(i, cell["id"], k)
            out[cell["id"]] = 1.0 - m
        return out

    def J(self, counts):
        pf = self.p_find(counts)
        return sum(c["value"] * c["prior"] * pf[c["id"]] for c in self.cells)

    def cost(self, counts):
        return sum(k * c["cost"] for k, c in zip(counts, self.cands))

    def group_counts(self, counts):
        g = Counter()
        for k, c in zip(counts, self.cands):
            for grp in c["groups"]:
                g[grp] += k
        return g

    def can_add(self, counts, i, budget=None, check_budget=True):
        budget = self.budget if budget is None else budget
        c = self.cands[i]
        if counts[i] + 1 > c["max_copies"]:
            return False
        if check_budget and self.cost(counts) + c["cost"] > budget + 1e-9:
            return False
        g = self.group_counts(counts)
        return all(g[grp] + 1 <= self.quotas[grp] for grp in c["groups"] if grp in self.quotas)

    def feasible(self, counts, budget=None):
        budget = self.budget if budget is None else budget
        if any(k > c["max_copies"] or k < 0 for k, c in zip(counts, self.cands)):
            return False
        if self.cost(counts) > budget + 1e-9:
            return False
        g = self.group_counts(counts)
        return all(g[grp] <= q for grp, q in self.quotas.items())


def greedy(pool, start=None, budget=None, by_ratio=True):
    """Add the feasible copy with the largest dJ/cost (or dJ) until nothing fits or dJ <= 1e-12."""
    counts = list(start) if start else [0] * pool.n
    j = pool.J(counts)
    path = []
    while True:
        best = None
        for i in range(pool.n):
            if not pool.can_add(counts, i, budget):
                continue
            counts[i] += 1
            dj = pool.J(counts) - j
            counts[i] -= 1
            score = dj / pool.cands[i]["cost"] if by_ratio else dj
            if best is None or score > best[0] + 1e-15:
                best = (score, i, dj)
        if best is None or best[2] <= 1e-12:
            break
        _, i, dj = best
        counts[i] += 1
        j += dj
        path.append({"add": pool.cands[i]["id"], "dJ": dj, "cost": pool.cands[i]["cost"],
                     "ratio": dj / pool.cands[i]["cost"], "J": j, "spent": pool.cost(counts), "phase": "greedy"})
    return counts, j, path


def seed_path(pool, seed):
    counts = [0] * pool.n
    j = 0.0
    path = []
    for i, k in enumerate(seed):
        for _ in range(k):
            counts[i] += 1
            nj = pool.J(counts)
            path.append({"add": pool.cands[i]["id"], "dJ": nj - j, "cost": pool.cands[i]["cost"],
                         "ratio": (nj - j) / pool.cands[i]["cost"], "J": nj, "spent": pool.cost(counts), "phase": "seed"})
            j = nj
    return path


def compose(pool, budget=None, s=1):
    """Best of cost-ratio greedy, plain greedy and seeds of size <= s completed by cost-ratio greedy."""
    budget = pool.budget if budget is None else budget
    sols = []
    c, j, p = greedy(pool, None, budget, True)
    sols.append(("cost-ratio greedy", c, j, p))
    c, j, p = greedy(pool, None, budget, False)
    sols.append(("plain greedy", c, j, p))
    for size in range(1, s + 1):
        for combo in itertools.combinations_with_replacement(range(pool.n), size):
            seed = [0] * pool.n
            for i in combo:
                seed[i] += 1
            if not pool.feasible(seed, budget):
                continue
            c, j, p = greedy(pool, seed, budget, True)
            sols.append((f"enumeration (seed size {size})", c, j, seed_path(pool, seed) + p))
    best = max(sols, key=lambda t: (t[2], -pool.cost(t[1])))
    summary = {}
    for name, _, j, _ in sols:
        key = "enumeration" if name.startswith("enumeration") else name
        summary[key] = max(summary.get(key, 0.0), j)
    return {"method": best[0], "counts": best[1], "J": best[2], "path": best[3], "by_method": summary}


def brute_force(pool, budget=None):
    budget = pool.budget if budget is None else budget
    best = ([0] * pool.n, 0.0)
    for counts in itertools.product(*[range(c["max_copies"] + 1) for c in pool.cands]):
        counts = list(counts)
        if pool.feasible(counts, budget):
            j = pool.J(counts)
            if j > best[1]:
                best = (counts, j)
    return best


def best_single(pool, budget=None):
    budget = pool.budget if budget is None else budget
    rows = []
    for i, c in enumerate(pool.cands):
        k = min(c["max_copies"], int(math.floor(budget / c["cost"] + 1e-9)))
        for g in c["groups"]:
            if g in pool.quotas:
                k = min(k, pool.quotas[g])
        counts = [0] * pool.n
        one = [0] * pool.n
        one[i] = 1
        counts[i] = max(k, 0)
        j = pool.J(counts)
        j1 = pool.J(one)
        rows.append({"candidate": c["id"], "copies": counts[i], "cost": counts[i] * c["cost"], "J": j,
                     "J_per_cost": j / (counts[i] * c["cost"]) if counts[i] else None,
                     "J_one_copy": j1, "J_one_per_cost": j1 / c["cost"]})
    return rows


def distorted_greedy(pool, lam, budget=None):
    """Distorted greedy (harshaw-2019) for lam*J - cost under cardinality m = sum of max_copies."""
    m = sum(c["max_copies"] for c in pool.cands)
    counts = [0] * pool.n
    j = 0.0
    if m <= 0:
        return counts, j
    for it in range(m):
        factor = (1.0 - 1.0 / m) ** (m - (it + 1))
        best = None
        for i in range(pool.n):
            if not pool.can_add(counts, i, budget):
                continue
            counts[i] += 1
            dj = pool.J(counts) - j
            counts[i] -= 1
            score = factor * lam * dj - pool.cands[i]["cost"]
            if best is None or score > best[0]:
                best = (score, i, dj)
        if best is not None and best[0] > 0:
            counts[best[1]] += 1
            j += best[2]
    return counts, j


def net_greedy(pool, lam, budget=None):
    """Add the copy with the largest lam*dJ - cost while lam*dJ >= cost."""
    counts = [0] * pool.n
    j = 0.0
    while True:
        best = None
        for i in range(pool.n):
            if not pool.can_add(counts, i, budget):
                continue
            counts[i] += 1
            dj = pool.J(counts) - j
            counts[i] -= 1
            score = lam * dj - pool.cands[i]["cost"]
            if best is None or score > best[0]:
                best = (score, i, dj)
        if best is None or best[0] < 0 or best[2] <= 1e-12:
            break
        counts[best[1]] += 1
        j += best[2]
    return counts, j


def guarantee_text(pool, s):
    if pool.quotas:
        return ("Group quotas present: heuristic, no approximation guarantee claimed "
                "(calinescu-2011 covers matroid-only cases).")
    if s >= 3:
        return ("Budget only, partial enumeration with seeds of size 3: at least 1 - 1/e (0.632) of the optimum "
                "(sviridenko-2004).")
    return ("Budget only, best of cost-ratio and plain greedy (seeds of size <= 2): at least (1 - 1/e)/2 (0.316) "
            "of the optimum (khuller-1999).")


INDEPENDENCE_NOTE = ("Different candidates are treated as independent (optimistic): correlated misses between "
                     "configurations are not modelled. For measured, correlation-preserving selection use "
                     "orch_metrics.py select (redteam-eval).")


def compose_report(pool, budget, s, lam=None, curve_n=8):
    res = compose(pool, budget, s)
    counts = res["counts"]
    spent = pool.cost(counts)
    chosen = [{"candidate": c["id"], "copies": k, "cost_each": c["cost"], "spent": k * c["cost"], "rho": c["rho"],
               "groups": c["groups"]} for k, c in zip(counts, pool.cands) if k]
    pf = pool.p_find(counts)
    cells = [{"cell": c["id"], "prior": c["prior"], "value": c["value"], "p_find_if_present": pf[c["id"]],
              "p_confirmed_find": c["prior"] * pf[c["id"]], "expected_value": c["value"] * c["prior"] * pf[c["id"]]}
             for c in pool.cells]
    singles = best_single(pool, budget)
    top = max(singles, key=lambda r: r["J"])
    max_one_ratio = max(r["J_one_per_cost"] for r in singles)
    team_ratio = res["J"] / spent if spent else None
    out = {"budget": budget, "enumerate": s, "method": res["method"], "J": res["J"], "spent": spent,
           "team_J_per_cost": team_ratio, "chosen": chosen, "cells": cells,
           "path": [dict(p, step=i + 1) for i, p in enumerate(res["path"])], "by_method": res["by_method"],
           "best_single": singles, "best_single_choice": top["candidate"], "best_single_J": top["J"],
           "gain_over_best_single": res["J"] - top["J"], "max_single_J_per_cost": max_one_ratio,
           "ratio_check": ("team J/cost <= best single member's J/cost (one copy): "
                           f"{fmt(team_ratio)} <= {max_one_ratio:.3g}; a team buys coverage, not efficiency "
                           "(derived from submodularity; harshaw-2019, tran-kiela-2026)"),
           "guarantee": guarantee_text(pool, s), "independence_warning": INDEPENDENCE_NOTE}
    if lam is not None:
        dc, dj = distorted_greedy(pool, lam, budget)
        gc, gj = net_greedy(pool, lam, budget)
        alts = [{"algorithm": "distorted greedy (harshaw-2019)", "counts": dict(zip([c["id"] for c in pool.cands], dc)),
                 "J": dj, "cost": pool.cost(dc), "net": lam * dj - pool.cost(dc)},
                {"algorithm": "add while lam*dJ >= cost", "counts": dict(zip([c["id"] for c in pool.cands], gc)),
                 "J": gj, "cost": pool.cost(gc), "net": lam * gj - pool.cost(gc)}]
        best = max(alts, key=lambda r: r["net"])
        out["net"] = {"lam": lam, "alternatives": alts, "choice": best["algorithm"],
                      "note": "Net mode maximises lam*J - cost within the budget, max_copies and quotas."}
    curve = []
    if curve_n and curve_n > 0:
        prev_b, prev_j = 0.0, 0.0
        for i in range(1, curve_n + 1):
            b = budget * i / curve_n
            r = compose(pool, b, s)
            bs = max(row["J"] for row in best_single(pool, b))
            curve.append({"budget": b, "J_team": r["J"], "spent": pool.cost(r["counts"]), "J_best_single": bs,
                          "slope": (r["J"] - prev_j) / (b - prev_b) if b > prev_b else None})
            prev_b, prev_j = b, r["J"]
    out["curve"] = curve
    out["final_slope"] = curve[-1]["slope"] if curve else None
    return out


def cmd_compose(a):
    pool = Pool(load_any(a.pool), a.budget)
    if pool.budget <= 0:
        sys.exit("give a positive budget (in the pool file or --budget)")
    out = compose_report(pool, pool.budget, a.enumerate, a.lam, a.curve)
    if a.json:
        dump(out)
        return
    print(f"## Team composition, budget {pool.budget:g}\n")
    table(out["chosen"], ["candidate", "copies", "cost_each", "spent", "rho", "groups"],
          f"Chosen team: J = {out['J']:.3g}, spent {out['spent']:g} ({out['method']})")
    table(out["cells"], ["cell", "prior", "value", "p_find_if_present", "p_confirmed_find", "expected_value"],
          "Per-cell probability of a confirmed find")
    table(out["path"], ["step", "phase", "add", "dJ", "cost", "ratio", "J", "spent"], "Greedy path")
    table([{"method": k, "J": v} for k, v in out["by_method"].items()], ["method", "J"], "Best J by method")
    table(out["best_single"], ["candidate", "copies", "cost", "J", "J_per_cost", "J_one_copy", "J_one_per_cost"],
          "Best single configuration (the baseline to beat)")
    print(f"Best single configuration: {out['best_single_choice']} with J = {out['best_single_J']:.3g}; "
          f"the team adds {out['gain_over_best_single']:.3g}.")
    print(f"Ratio check: {out['ratio_check']}.\n")
    if "net" in out:
        n = out["net"]
        table(n["alternatives"], ["algorithm", "counts", "J", "cost", "net"], f"Net value lam*J - cost, lam = {n['lam']:g}")
        print(f"Net mode choice: {n['choice']}. {n['note']}\n")
    if out["curve"]:
        table(out["curve"], ["budget", "J_team", "spent", "J_best_single", "slope"], "Budget curve")
        msg = f"Final slope dJ/dcost = {fmt(out['final_slope'])}."
        if a.lam is not None and out["final_slope"] is not None:
            v = out["final_slope"] * a.lam
            msg += f" Slope x lam = {v:.3g}: " + ("keep spending." if v >= 1 else "stop spending (below 1).")
        else:
            msg += " Stop spending when slope x (worth of one unit of J in cost units) falls below 1."
        print(msg + "\n")
    print("Guarantee: " + out["guarantee"])
    print("WARNING: " + out["independence_warning"])

# ----------------------------------------------------------------------------- assign


def solve_assignment(slots, copies, score):
    """Maximise filled slots first, then total fit. score(slot, copy) -> float or None (not allowed)."""
    if not slots or not copies:
        return [None] * len(slots), 0.0
    vals = [[score(s, c) for c in copies] for s in slots]
    big = 1e3 * (1.0 + sum(abs(v) for row in vals for v in row if v is not None))
    cost = [[big if v is None else -v for v in row] for row in vals]
    assign, _ = hungarian(cost)
    out, total = [], 0.0
    for i, j in enumerate(assign):
        if j >= 0 and vals[i][j] is not None:
            out.append(j)
            total += vals[i][j]
        else:
            out.append(None)
    return out, total


def select_skills(role, sk):
    cap = int(sk.get("cap", 3))
    chosen = []
    for name in sk.get("required") or []:
        if name not in chosen:
            chosen.append(str(name))
    conflicts = [set(map(str, pair)) for pair in sk.get("conflicts") or []]
    excluded = []
    cat = [s for s in sk.get("catalogue") or [] if not s.get("roles") or role in s["roles"]]
    cat.sort(key=lambda s: (-float(s.get("utility", 0.0)), str(s.get("name"))))
    for s in cat:
        name = str(s.get("name"))
        if name in chosen:
            continue
        clash = [c for c in chosen if {name, c} in conflicts]
        if s.get("self_written") is True and s.get("verified") is not True:
            excluded.append({"skill": name, "reason": "self-written and not verified (T10)"})
        elif float(s.get("utility", 0.0)) <= 0:
            excluded.append({"skill": name, "reason": "utility <= 0"})
        elif clash:
            excluded.append({"skill": name, "reason": f"conflicts with {clash[0]}"})
        elif len(chosen) >= cap:
            excluded.append({"skill": name, "reason": f"cap of {cap} reached"})
        else:
            chosen.append(name)
    return chosen, excluded


def assign_team(spec):
    models = {str(m["id"]): dict(m) for m in spec.get("models") or []}
    fit = {str(m): {str(r): float(v) for r, v in (d or {}).items() if v is not None}
           for m, d in (spec.get("fit") or {}).items()}
    for m in fit:
        if m not in models:
            sys.exit(f"fit: model '{m}' is not declared under models")
    slots = []
    for r in spec.get("roles") or []:
        grp = r.get("group") or ("producer" if r["id"] in PRODUCER_ROLES else "reviewer")
        for k in range(int(r.get("slots", 1))):
            slots.append({"slot": f"{r['id']}#{k + 1}", "role": str(r["id"]), "group": grp})
    copies = [(mid, k) for mid, m in models.items() for k in range(int(m.get("max_slots", 1)))]
    gap = spec.get("tier_gap")
    policy = spec.get("reviewer_family_policy", "different-from-producer")

    def f(slot, mid):
        return fit.get(mid, {}).get(slot["role"])

    prod = [s for s in slots if s["group"] == "producer"]
    rev = [s for s in slots if s["group"] != "producer"]
    tiers = sorted({float(m["tier"]) for m in models.values() if m.get("tier") is not None})
    bands = [(t, t + float(gap)) for t in tiers] if gap is not None and tiers else [(None, None)]
    best = None
    for lo, hi in bands:
        def sc(s, c, lo=lo, hi=hi):
            t = models[c[0]].get("tier")
            if lo is not None and t is not None and not lo <= float(t) <= hi:
                return None
            return f(s, c[0])
        a1, t1 = solve_assignment(prod, copies, sc)
        key = (sum(x is not None for x in a1), t1)
        if best is None or key > best[0]:
            best = (key, a1, t1, (lo, hi))
    _, a1, t1, band = best
    used = {j for j in a1 if j is not None}
    prod_fams = sorted({str(models[copies[j][0]].get("family")) for j in used} - {"None", "none"})
    excl = set(prod_fams) if policy == "different-from-producer" else set()
    free = [j for j in range(len(copies)) if j not in used]

    def sc2(s, j):
        mid = copies[j][0]
        if str(models[mid].get("family")) in excl:
            return None
        return f(s, mid)
    a2, t2 = solve_assignment(rev, free, sc2)
    a2 = [free[j] if j is not None else None for j in a2]
    au, tu = solve_assignment(slots, copies, lambda s, c: f(s, c[0]))

    sk = spec.get("skills") or {}
    rows, infeasible, excluded = [], [], {}
    for s, j in list(zip(prod, a1)) + list(zip(rev, a2)):
        if j is None:
            fitting = [m for m in models if f(s, m) is not None]
            if not fitting:
                why = "no model has a fit score for this role"
            elif s["group"] == "producer" and band[0] is not None and not any(
                    band[0] <= float(models[m].get("tier", band[0])) <= band[1] for m in fitting):
                why = f"no fitting model in tier band {band[0]:g}-{band[1]:g}"
            elif s["group"] != "producer" and all(str(models[m].get("family")) in excl for m in fitting):
                why = "every fitting model is from a producer family (" + ", ".join(sorted(excl)) + ")"
            else:
                why = "fitting models have no free slots left"
            infeasible.append({"slot": s["slot"], "role": s["role"], "reason": why})
            rows.append(dict(s, model=None, family=None, tier=None, fit=None, skills=[]))
            continue
        mid = copies[j][0]
        chosen, ex = select_skills(s["role"], sk)
        excluded[s["role"]] = ex
        rows.append(dict(s, model=mid, family=models[mid].get("family"), tier=models[mid].get("tier"),
                         fit=f(s, mid), skills=chosen))
    total = t1 + t2
    return {"band": {"low": band[0], "high": band[1]} if band[0] is not None else None,
            "policy": policy, "producer_families": prod_fams, "assignment": rows, "infeasible": infeasible,
            "total_fit": total, "filled": sum(r["model"] is not None for r in rows), "slots": len(slots),
            "unconstrained_fit": tu, "unconstrained_filled": sum(x is not None for x in au),
            "unconstrained": [dict(s, model=copies[j][0] if j is not None else None) for s, j in zip(slots, au)],
            "fit_given_up": tu - total,
            "skills_excluded": [dict(e, role=r) for r, ex in excluded.items() for e in ex],
            "sources": ["kuhn-1955"]}


def cmd_assign(a):
    out = assign_team(load_any(a.fit))
    if a.json:
        dump(out)
        return
    b = out["band"]
    title = (f"Assignment: tier band {b['low']:g}-{b['high']:g} for producers, " if b else "Assignment: ") + \
        f"reviewers {out['policy']} (producer families: {fmt(out['producer_families'])})"
    table(out["assignment"], ["slot", "role", "group", "model", "family", "tier", "fit", "skills"], title)
    if out["infeasible"]:
        table(out["infeasible"], ["slot", "role", "reason"], "INFEASIBLE slots")
    table([dict(r, assigned=r["model"]) for r in out["unconstrained"]], ["slot", "role", "assigned"],
          "Unconstrained optimum (plain Hungarian over all slots)")
    print(f"Total fit {out['total_fit']:.3g} ({out['filled']}/{out['slots']} slots); unconstrained "
          f"{out['unconstrained_fit']:.3g} ({out['unconstrained_filled']}/{out['slots']}); fit given up to the "
          f"constraints {out['fit_given_up']:.3g}. Hungarian algorithm: kuhn-1955.\n")
    if out["skills_excluded"]:
        table(out["skills_excluded"], ["role", "skill", "reason"], "Skills left out")

# ----------------------------------------------------------------------------- main


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = p.add_subparsers(dest="cmd", required=True)

    def sub(name, help_):
        q = sp.add_parser(name, help=help_)
        q.add_argument("--json", action="store_true", help="machine-readable output")
        return q

    q = sub("rules", "print the lint rule catalogue")
    q.set_defaults(fn=cmd_rules)
    q = sub("lint", "check a team plan against the rules")
    q.add_argument("team", help="team plan (.yaml or .json; - for standard input)")
    q.add_argument("--assume-r", type=float, default=0.3, help="panel error correlation when the plan gives none")
    q.add_argument("--strict", action="store_true", help="exit 1 on warnings too")
    q.set_defaults(fn=cmd_lint)
    q = sub("jury", "critic-panel size and majority accuracy")
    q.add_argument("--p", required=True, help="critic accuracy, or a comma-separated list for heterogeneous critics")
    q.add_argument("--r", type=float, default=0.0, help="common error correlation between critics")
    q.add_argument("--n-max", type=int, default=15)
    q.add_argument("--min-gain", type=float, default=0.01)
    q.set_defaults(fn=cmd_jury)
    q = sub("attempts", "how many repeat attempts of one configuration")
    q.add_argument("--q", type=float, help="mean per-attempt detection probability")
    q.add_argument("--rho", type=float, help="intra-class correlation of detection across attempts")
    q.add_argument("--findings", help="findings log (.jsonl) for fitting q and rho")
    q.add_argument("--runs", help="runs manifest (.jsonl) with planted bug ids")
    q.add_argument("--config", help="configuration to fit")
    q.add_argument("--max-k", type=int, default=20)
    q.add_argument("--cost-per-attempt", type=float)
    q.add_argument("--min-gain", type=float, default=0.01)
    q.add_argument("--alt-gain-per-cost", type=float, help="recall per cost unit of the best alternative configuration")
    q.set_defaults(fn=cmd_attempts)
    q = sub("compose", "budgeted team composition over candidate configurations")
    q.add_argument("pool", help="candidate pool (.yaml or .json)")
    q.add_argument("--budget", type=float)
    q.add_argument("--enumerate", type=int, default=1, choices=[0, 1, 2, 3], help="seed size for partial enumeration")
    q.add_argument("--lam", type=float, help="worth of one unit of J in cost units (net-value mode)")
    q.add_argument("--curve", type=int, default=8, help="points on the budget curve (0 = none)")
    q.set_defaults(fn=cmd_compose)
    q = sub("assign", "assign models and skills to roles")
    q.add_argument("fit", help="roles, models, fit scores and skills (.yaml or .json)")
    q.set_defaults(fn=cmd_assign)
    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
