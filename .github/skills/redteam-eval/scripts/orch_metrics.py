#!/usr/bin/env python3
"""Measure whether a multi-agent red-team set-up is worth its cost.

Reads a findings log (JSONL, one candidate finding per line) and, optionally, a runs
manifest (JSONL, one run per line). Formats: redteam-eval/templates/*.schema.json.

Subcommands
  summary      per-configuration metrics: distinct confirmed bugs, planted-bug recall,
               gate precision, cost per confirmed bug (mean, sd, ~95% CI over seeds)
  credit       Shapley credit for the "distinct confirmed bugs" objective, grouped by
               agent / model_family / role / team (exact closed form, see below)
  correlation  pairwise correlation of missed planted bugs between groups
  recapture    capture-recapture estimate of total and remaining bugs (Chapman, Chao2,
               first-order jackknife), with a planted-bug calibration check
  partition    Loreau-Hector partition of a team's gain into complementarity and selection
  skills       main effect (Banzhaf estimate) of each skill from runs that switch skills on
               and off at random (swarm-style runs)
  select       greedy budgeted selection of configurations that maximises expected distinct
               coverage, using measured runs (keeps correlated misses)
  tournament   diversity-weighted scores for competing red cells; court accuracy for blue
  panel        critic/jury diagnostics: accuracy, Brier score, log-odds weights, error correlation,
               effective panel size, majority vs weighted vs surprisingly-popular, good/bad diversity
  allocate     search-theory allocation of effort across surfaces (prior x detectability, Bayesian
               down-weighting of surfaces searched without a find)

Exact Shapley credit for coverage. With v(S) = sum of weights of bugs found by at least
one member of S, each bug b found by the set F_b of players is a game where any member of
F_b suffices. By symmetry, null-player and efficiency, each finder gets w_b/|F_b|. Credit is
computed per run and averaged over runs (Shapley is linear in the game).

Standard library only; PyYAML is used for .yaml inputs when installed.
"""
from __future__ import annotations

import argparse
import itertools
import json
import math
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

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
    return runs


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


def members_of(run, findings_in_run, by):
    """Groups that took part in a run: from run['members'] if given, else from findings."""
    if run.get("members"):
        vals = set()
        for m in run["members"]:
            v = m.get(by)
            if isinstance(v, list):
                sys.exit(f"'{by}' is a list on run members; use the 'skills' subcommand instead")
            if v is not None:
                vals.add(str(v))
        if vals:
            return vals
    return {str(f.get(by)) for f in findings_in_run if f.get(by) is not None}


def by_run(findings):
    d = defaultdict(list)
    for f in findings:
        d[f["run_id"]].append(f)
    return d


def mean_sd_ci(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None, None, None
    m = statistics.fmean(xs)
    if len(xs) < 2:
        return m, None, None
    sd = statistics.stdev(xs)
    return m, sd, 1.96 * sd / math.sqrt(len(xs))


def fmt(x, nd=2):
    if x is None:
        return "-"
    if isinstance(x, float):
        return f"{x:.{nd}f}"
    return str(x).replace("|", "\\|")


def emit(rows, cols, as_json, title=None):
    if as_json:
        print(json.dumps(rows, indent=2, default=list))
        return
    if title:
        print(f"### {title}\n")
    print("| " + " | ".join(cols) + " |")
    print("|" + "---|" * len(cols))
    for r in rows:
        print("| " + " | ".join(fmt(r.get(c)) for c in cols) + " |")
    print()


# ----------------------------------------------------------------------------- summary


def per_run_stats(findings, runs):
    fr = by_run(findings)
    out = {}
    for rid, run in runs.items():
        fs = fr.get(rid, [])
        conf = [f for f in fs if is_confirmed(f)]
        rej = [f for f in fs if f.get("verdict") == "rejected"]
        real = {bkey(f) for f in conf if not f.get("planted_id")}
        planted_found = {str(f["planted_id"]) for f in conf if f.get("planted_id")}
        planted_total = {str(p) for p in run.get("planted", [])}
        if planted_total:
            planted_found &= planted_total
        cost = float(run.get("cost_usd") or 0.0)
        distinct = len(real) + len(planted_found)
        out[rid] = {
            "run_id": rid,
            "config": run.get("config"),
            "real": len(real),
            "planted_found": len(planted_found),
            "planted_total": len(planted_total),
            "recall": (len(planted_found) / len(planted_total)) if planted_total else None,
            "precision": (len(conf) / (len(conf) + len(rej))) if (conf or rej) else None,
            "cost": cost,
            "cost_per_confirmed": (cost / distinct) if distinct else None,
            "_real": real,
            "_planted": planted_found,
        }
    return out


def cmd_summary(a):
    findings = load_findings(a.findings)
    runs = load_runs(a.runs, findings)
    stats = per_run_stats(findings, runs)
    by_cfg = defaultdict(list)
    for s in stats.values():
        by_cfg[s["config"]].append(s)
    rows = []
    for cfg, ss in sorted(by_cfg.items(), key=lambda kv: str(kv[0])):
        row = {"config": cfg, "runs": len(ss)}
        for m in ("real", "recall", "precision", "cost", "cost_per_confirmed"):
            mu, sd, ci = mean_sd_ci([s[m] for s in ss])
            row[m] = mu
            row[m + "_ci95"] = ci
        row["real_union_all_runs"] = len(set().union(*[s["_real"] for s in ss]))
        rows.append(row)
    cols = ["config", "runs", "real", "real_ci95", "recall", "recall_ci95", "precision",
            "cost", "cost_per_confirmed", "real_union_all_runs"]
    emit(rows, cols, a.json, "Per-configuration results (mean over runs; ci95 = half-width)")


# ----------------------------------------------------------------------------- credit


def shapley_coverage_run(fs, by, weight):
    finders = defaultdict(set)
    w = {}
    for f in fs:
        if not is_confirmed(f):
            continue
        g = f.get(by)
        if isinstance(g, list):
            sys.exit(f"'{by}' is a list; use the 'skills' subcommand for skills")
        k = bkey(f)
        finders[k].add(str(g if g is not None else "unknown"))
        wk = float(f.get("severity") or 1.0) if weight == "severity" else 1.0
        w[k] = max(w.get(k, 0.0), wk)
    credit, unique = Counter(), Counter()
    for k, F in finders.items():
        for g in F:
            credit[g] += w[k] / len(F)
        if len(F) == 1:
            unique[next(iter(F))] += w[k]
    return credit, unique, sum(w.values())


def cmd_credit(a):
    findings = load_findings(a.findings)
    if a.config:
        findings = [f for f in findings if f.get("config") == a.config]
    fr = by_run(findings)
    tot_credit, tot_unique, totals = Counter(), Counter(), []
    for rid, fs in fr.items():
        c, u, t = shapley_coverage_run(fs, a.by, a.weight)
        tot_credit.update(c)
        tot_unique.update(u)
        totals.append(t)
    n = max(1, len(fr))
    grand = sum(totals) / n
    rows = []
    for g in sorted(tot_credit, key=lambda x: -tot_credit[x]):
        rows.append({a.by: g, "shapley_per_run": tot_credit[g] / n,
                     "share": (tot_credit[g] / n) / grand if grand else None,
                     "unique_per_run": tot_unique[g] / n})
    emit(rows, [a.by, "shapley_per_run", "share", "unique_per_run"], a.json,
         f"Shapley credit by {a.by} (runs={len(fr)}, distinct confirmed per run={grand:.2f})")


# ----------------------------------------------------------------------------- correlation


def pearson(x, y):
    if len(x) < 2:
        return None
    mx, my = statistics.fmean(x), statistics.fmean(y)
    sx = math.sqrt(sum((a - mx) ** 2 for a in x))
    sy = math.sqrt(sum((b - my) ** 2 for b in y))
    if sx == 0 or sy == 0:
        return None
    return sum((a - mx) * (b - my) for a, b in zip(x, y)) / (sx * sy)


def cmd_correlation(a):
    findings = load_findings(a.findings)
    runs = load_runs(a.runs, findings)
    if a.config:
        runs = {k: v for k, v in runs.items() if v.get("config") in a.config}
    fr = by_run(findings)
    exp = defaultdict(list)  # (group, planted) -> found flags
    for rid, run in runs.items():
        planted = [str(p) for p in run.get("planted", [])]
        if not planted:
            continue
        fs = fr.get(rid, [])
        groups = members_of(run, fs, a.by)
        found = {(str(f.get(a.by)), str(f["planted_id"])) for f in fs
                 if is_confirmed(f) and f.get("planted_id")}
        for g in groups:
            for p in planted:
                exp[(g, p)].append(1 if (g, p) in found else 0)
    groups = sorted({g for g, _ in exp})
    rows = []
    for g, h in itertools.combinations(groups, 2):
        common = sorted({p for (x, p) in exp if x == g} & {p for (x, p) in exp if x == h})
        if not common:
            continue
        mg = [1 - statistics.fmean(exp[(g, p)]) for p in common]
        mh = [1 - statistics.fmean(exp[(h, p)]) for p in common]
        joint = sum(x * y for x, y in zip(mg, mh))
        rows.append({
            "pair": f"{g} / {h}", "planted_bugs": len(common),
            "miss_rate_a": statistics.fmean(mg), "miss_rate_b": statistics.fmean(mh),
            "p_b_misses_given_a_misses": (joint / sum(mg)) if sum(mg) else None,
            "phi_of_misses": pearson(mg, mh),
        })
    emit(rows, ["pair", "planted_bugs", "miss_rate_a", "miss_rate_b",
                "p_b_misses_given_a_misses", "phi_of_misses"], a.json,
         f"Correlation of missed planted bugs by {a.by} (run on solo arms for intrinsic correlation)")


# ----------------------------------------------------------------------------- recapture


def estimators(sets):
    k = len(sets)
    union = set().union(*sets) if sets else set()
    s_obs = len(union)
    cnt = Counter(x for s in sets for x in s)
    q1 = sum(1 for v in cnt.values() if v == 1)
    q2 = sum(1 for v in cnt.values() if v == 2)
    res = {"sources": k, "observed": s_obs, "found_once": q1, "found_twice": q2}
    if k >= 2:
        f = (k - 1) / k
        chao2 = s_obs + (f * q1 * q1 / (2 * q2) if q2 > 0 else f * q1 * (q1 - 1) / 2)
        res["chao2"] = chao2
        res["jackknife1"] = s_obs + q1 * f
    if k == 2:
        n1, n2 = len(sets[0]), len(sets[1])
        m = len(sets[0] & sets[1])
        ch = (n1 + 1) * (n2 + 1) / (m + 1) - 1
        var = (n1 + 1) * (n2 + 1) * (n1 - m) * (n2 - m) / ((m + 1) ** 2 * (m + 2))
        res.update({"chapman": ch, "chapman_ci95": 1.96 * math.sqrt(var), "overlap": m})
    best = res.get("chapman", res.get("chao2"))
    if best is not None:
        best = max(best, s_obs)
        res["estimate"] = best
        res["remaining"] = best - s_obs
        res["completeness"] = s_obs / best if best else None
    return res


def cmd_recapture(a):
    findings = load_findings(a.findings)
    if a.config:
        findings = [f for f in findings if f.get("config") in a.config]
    if a.target:
        findings = [f for f in findings if f.get("target") == a.target]
    src = defaultdict(set)
    src_p = defaultdict(set)
    for f in findings:
        if not is_confirmed(f):
            continue
        s = str(f.get(a.by))
        (src_p if f.get("planted_id") else src)[s].add(bkey(f))
    names = sorted(set(src) | set(src_p))
    real = estimators([src[n] for n in names])
    rows = [dict(kind="real bugs", **real)]
    if any(src_p.values()):
        cal = estimators([src_p[n] for n in names])
        rows.append(dict(kind="planted (calibration)", **cal))
    cols = ["kind", "sources", "observed", "found_once", "found_twice", "overlap", "chapman",
            "chapman_ci95", "chao2", "jackknife1", "estimate", "remaining", "completeness"]
    emit(rows, cols, a.json, f"Capture-recapture over sources = {a.by}")
    if not a.json and len(rows) > 1 and a.planted_total:
        est = rows[1].get("estimate")
        print(f"Calibration: planted bugs present = {a.planted_total}; estimator said {fmt(est)}. "
              "If the estimate is far below the truth, hunters are correlated or detectability is "
              "uneven: treat the real-bug estimate as a lower bound.\n")


# ----------------------------------------------------------------------------- partition


def cmd_partition(a):
    findings = load_findings(a.findings)
    runs = load_runs(a.runs, findings)
    stats = per_run_stats(findings, runs)

    def mean_distinct(cfg):
        xs = [s["real"] + s["planted_found"] for s in stats.values() if s["config"] == cfg]
        if not xs:
            sys.exit(f"no runs for configuration {cfg}")
        return statistics.fmean(xs)

    mono = dict(x.split("=", 1) for x in a.mono)
    share = {k: float(v) for k, v in (x.split("=", 1) for x in (a.share or []))}
    members = list(mono)
    n = len(members)
    team_f = [f for f in findings if f.get("config") == a.team]
    fr = by_run(team_f)
    cred = Counter()
    for fs in fr.values():
        c, _, _ = shapley_coverage_run(fs, a.by, "none")
        cred.update(c)
    nrun = max(1, len(fr))
    y_team = mean_distinct(a.team)
    rows, dry, M = [], [], []
    for m in members:
        Mi = mean_distinct(mono[m])
        Yi = cred.get(m, 0.0) / nrun
        rye = share.get(m, 1.0 / n)
        ryo = Yi / Mi if Mi else 0.0
        dry.append(ryo - rye)
        M.append(Mi)
        rows.append({"member": m, "alone_full_budget": Mi, "credit_in_team": Yi,
                     "expected_share": rye, "relative_yield": ryo})
    exp_y = sum(r["expected_share"] * r["alone_full_budget"] for r in rows)
    mdry, mM = statistics.fmean(dry), statistics.fmean(M)
    ce = n * mdry * mM
    se = n * (statistics.fmean([d * x for d, x in zip(dry, M)]) - mdry * mM)
    summary = {"team_distinct_per_run": y_team, "expected_without_interaction": exp_y,
               "net_effect": sum(r["credit_in_team"] for r in rows) - exp_y,
               "complementarity": ce, "selection": se,
               "best_member_alone": max(M), "beats_best_member": y_team > max(M)}
    if a.self_config:
        ys = mean_distinct(a.self_config)
        summary["best_member_self_ensemble"] = ys
        summary["diversity_gain_vs_self_ensemble"] = y_team - ys
    if a.json:
        print(json.dumps({"members": rows, "summary": summary}, indent=2))
    else:
        emit(rows, ["member", "alone_full_budget", "credit_in_team", "expected_share", "relative_yield"],
             False, f"Loreau-Hector partition for team {a.team}")
        for k, v in summary.items():
            print(f"- {k}: {fmt(v)}")
        print("\nRead: complementarity > 0 means members find different bugs; selection > 0 means "
              "the gain comes from the strongest member. Splitting one budget into several short runs "
              "also raises the net effect, so the decisive test is diversity_gain_vs_self_ensemble "
              "(pass --self-config with N copies of the best member at the same budget).\n")


# ----------------------------------------------------------------------------- skills


def cmd_skills(a):
    findings = load_findings(a.findings)
    runs = load_runs(a.runs, findings)
    stats = per_run_stats(findings, runs)
    if a.config:
        stats = {k: v for k, v in stats.items() if v["config"] in a.config}
    rs = []
    for rid, s in stats.items():
        run = runs[rid]
        sk = set(run.get("skills") or [])
        for m in run.get("members") or []:
            sk |= set(m.get("skills") or [])
        y = {"distinct": s["real"] + s["planted_found"], "real": s["real"],
             "recall": s["recall"]}[a.metric]
        if y is not None:
            rs.append((sk, y))
    if not rs:
        sys.exit("no runs with skills and outcomes")
    allsk = sorted(set().union(*[sk for sk, _ in rs]))
    rng = random.Random(a.seed)
    rows = []
    for s in allsk:
        w = [y for sk, y in rs if s in sk]
        wo = [y for sk, y in rs if s not in sk]
        if not w or not wo:
            rows.append({"skill": s, "runs_with": len(w), "runs_without": len(wo), "effect": None})
            continue
        eff = statistics.fmean(w) - statistics.fmean(wo)
        boots = []
        for _ in range(a.boot):
            bw = [rng.choice(w) for _ in w]
            bo = [rng.choice(wo) for _ in wo]
            boots.append(statistics.fmean(bw) - statistics.fmean(bo))
        boots.sort()
        lo, hi = boots[int(0.025 * len(boots))], boots[int(0.975 * len(boots)) - 1]
        rows.append({"skill": s, "runs_with": len(w), "runs_without": len(wo), "effect": eff,
                     "ci95_low": lo, "ci95_high": hi})
    rows.sort(key=lambda r: -(r["effect"] if r["effect"] is not None else -1e9))
    emit(rows, ["skill", "runs_with", "runs_without", "effect", "ci95_low", "ci95_high"], a.json,
         f"Skill main effects on '{a.metric}' (unbiased Banzhaf estimate when each skill is switched "
         "on independently at random)")


# ----------------------------------------------------------------------------- select


def cmd_select(a):
    findings = load_findings(a.findings)
    runs = load_runs(a.runs, findings)
    stats = per_run_stats(findings, runs)
    sev = {}
    for f in findings:
        if is_confirmed(f):
            sev[bkey(f)] = max(sev.get(bkey(f), 0.0), float(f.get("severity") or 1.0))
    sets, costs = defaultdict(list), defaultdict(list)
    for s in stats.values():
        if a.config and s["config"] not in a.config:
            continue
        keys = set(s["_real"]) | {"planted:" + p for p in s["_planted"]}
        if not a.include_planted:
            keys = {k for k in keys if not is_planted_key(k)}
        sets[s["config"]].append(keys)
        costs[s["config"]].append(s["cost"])
    cfgs = sorted(sets, key=str)
    cost = {c: (statistics.fmean(costs[c]) or 1e-9) for c in cfgs}

    def w(keys):
        return sum(sev.get(k, 1.0) if a.weight == "severity" else 1.0 for k in keys)

    rng = random.Random(a.seed)
    perms = {c: [rng.sample(range(len(sets[c])), len(sets[c])) for _ in range(a.samples)] for c in cfgs}

    def cov(counts):
        tot = 0.0
        for t in range(a.samples):
            u = set()
            for c, k in counts.items():
                for idx in perms[c][t][:k]:
                    u |= sets[c][idx]
            tot += w(u)
        return tot / a.samples

    counts, spent, cur, steps = Counter(), 0.0, 0.0, []
    while True:
        best = None
        for c in cfgs:
            if counts[c] >= len(sets[c]) or spent + cost[c] > a.budget + 1e-9:
                continue
            trial = counts.copy()
            trial[c] += 1
            gain = cov(trial) - cur
            ratio = gain / cost[c]
            if best is None or ratio > best[0] + 1e-12:
                best = (ratio, gain, c)
        if best is None or best[1] <= 1e-12:
            break
        counts[best[2]] += 1
        spent += cost[best[2]]
        cur += best[1]
        steps.append({"step": len(steps) + 1, "add": best[2], "gain": best[1],
                      "gain_per_cost": best[0], "expected_coverage": cur, "spent": spent})
    pure = []
    for c in cfgs:
        k = min(len(sets[c]), int(a.budget // cost[c]))
        if k > 0:
            pure.append({"config": c, "copies": k, "expected_coverage": cov({c: k}), "spent": k * cost[c]})
    pure.sort(key=lambda r: -r["expected_coverage"])
    if a.json:
        print(json.dumps({"greedy": steps, "team": dict(counts), "expected_coverage": cur,
                          "single_config": pure}, indent=2))
        return
    emit(steps, ["step", "add", "gain", "gain_per_cost", "expected_coverage", "spent"], False,
         f"Greedy selection under budget {a.budget}")
    emit(pure, ["config", "copies", "expected_coverage", "spent"], False,
         "Single-configuration teams at the same budget (the baseline to beat)")
    if True:
        team = ", ".join(f"{c} x{k}" for c, k in counts.items() if k)
        best_pure = pure[0]["expected_coverage"] if pure else 0.0
        pick = "greedy mix" if cur >= best_pure else f"{pure[0]['config']} alone"
        print(f"Chosen: {pick}. Greedy mix = [{team}], expected coverage {cur:.2f} vs best single "
              f"configuration {best_pure:.2f}. Copies are limited to the measured runs per "
              "configuration; measure more seeds before trusting large teams.\n")


# ----------------------------------------------------------------------------- tournament


def cmd_tournament(a):
    findings = load_findings(a.findings)
    archive = {}
    if a.archive and Path(a.archive).exists():
        archive = json.loads(Path(a.archive).read_text(encoding="utf-8"))
    score, sub, rej, planted, novel_cells = Counter(), Counter(), Counter(), Counter(), Counter()
    order = sorted(findings, key=lambda f: (str(f.get("round") or f["run_id"]), str(f.get("ts") or "")))
    for f in order:
        team = str(f.get("team") or f.get("config") or "unknown")
        if f.get("verdict") in ("confirmed", "rejected"):
            sub[team] += 1
        if f.get("verdict") == "rejected":
            rej[team] += 1
            continue
        if not is_confirmed(f):
            continue
        if f.get("planted_id"):
            planted[team] += 1
            continue
        cell, k = cell_of(f), bkey(f)
        ev = int(f.get("evidence_level") or 3)
        cell_d = archive.setdefault(cell, {})
        if not cell_d:
            wgt = 3.0
            novel_cells[team] += 1
        elif k not in cell_d:
            wgt = 2.0
        elif ev > int(cell_d[k]["evidence_level"]):
            wgt = 1.0
        else:
            wgt = 0.0
        if wgt > 0:
            cell_d[k] = {"evidence_level": ev, "team": team, "round": f.get("round") or f["run_id"]}
        sevw = 0.5 + float(f.get("severity") or 3) / 4.0
        score[team] += wgt * sevw
    rows = []
    for t in sorted(set(sub) | set(score) | set(planted)):
        rows.append({"team": t, "score": score[t] - a.penalty * rej[t], "novel_cells": novel_cells[t],
                     "submitted": sub[t], "rejected": rej[t],
                     "precision": (1 - rej[t] / sub[t]) if sub[t] else None,
                     "planted_found": planted[t]})
    rows.sort(key=lambda r: -r["score"])
    blue = Counter()
    for f in findings:
        st, v = f.get("defence"), f.get("verdict")
        if st in ("rebutted", "conceded") and v in ("confirmed", "rejected"):
            blue[(st, v)] += 1
    brow = []
    if blue:
        good = blue[("rebutted", "rejected")] + blue[("conceded", "confirmed")]
        tot = sum(blue.values())
        brow = [{"rebutted_and_rejected": blue[("rebutted", "rejected")],
                 "rebutted_but_confirmed": blue[("rebutted", "confirmed")],
                 "conceded_and_confirmed": blue[("conceded", "confirmed")],
                 "conceded_but_rejected": blue[("conceded", "rejected")],
                 "court_accuracy": good / tot if tot else None}]
    if a.json:
        print(json.dumps({"red": rows, "blue": brow}, indent=2))
    else:
        emit(rows, ["team", "score", "novel_cells", "submitted", "rejected", "precision", "planted_found"],
             False, "Red cells (confirmed, archive-novel findings; planted bugs reported separately)")
        if brow:
            emit(brow, list(brow[0]), False, "Blue team in court (stance vs final verdict)")
    if a.archive:
        Path(a.archive).write_text(json.dumps(archive, indent=2, sort_keys=True), encoding="utf-8")



# ----------------------------------------------------------------------------- panel


def _vote_real(v):
    return str(v.get("vote", "")).lower() in ("real", "true", "promote", "1", "yes")


def cmd_panel(a):
    """Critic and jury panel diagnostics from per-critic votes on decided candidates."""
    findings = load_findings(a.findings)
    items = []  # (truth, {critic: (vote_real, p, forecast)})
    fam = {}
    for f in findings:
        if f.get("verdict") not in ("confirmed", "rejected") or not f.get("votes"):
            continue
        truth = f["verdict"] == "confirmed"
        vs = {}
        for v in f["votes"]:
            c = str(v.get("critic") or v.get("agent"))
            fam[c] = v.get("model_family")
            vs[c] = (_vote_real(v), v.get("p"), v.get("forecast_real"))
        items.append((truth, vs))
    if not items:
        sys.exit("no decided candidates with a 'votes' list")
    critics = sorted({c for _, vs in items for c in vs})
    rows, w = [], {}
    for c in critics:
        seen = [(t, vs[c]) for t, vs in items if c in vs]
        n = len(seen)
        correct = sum(1 for t, (r, _, _) in seen if r == t)
        said_real = [t for t, (r, _, _) in seen if r]
        conf = [r for t, (r, _, _) in seen if t]
        acc_s = (correct + 1) / (n + 2)  # Laplace-smoothed
        w[c] = math.log(acc_s / (1 - acc_s))
        briers = [(float(p) - (1.0 if t else 0.0)) ** 2 for t, (_, p, _) in seen if p is not None]
        rows.append({"critic": c, "family": fam.get(c), "votes": n, "accuracy": correct / n,
                     "precision": (sum(said_real) / len(said_real)) if said_real else None,
                     "recall": (sum(conf) / len(conf)) if conf else None,
                     "brier": statistics.fmean(briers) if briers else None, "logodds_weight": w[c]})
    # pairwise error correlation over shared items
    pairs, rhos = [], []
    for c1, c2 in itertools.combinations(critics, 2):
        shared = [(t, vs[c1][0], vs[c2][0]) for t, vs in items if c1 in vs and c2 in vs]
        if len(shared) < 3:
            continue
        e1 = [1 if r != t else 0 for t, r, _ in shared]
        e2 = [1 if r != t else 0 for t, _, r in shared]
        rho = pearson(e1, e2)
        if rho is not None:
            rhos.append(rho)
            pairs.append({"pair": f"{c1} / {c2}", "shared": len(shared), "error_corr": rho})
    rho_bar = statistics.fmean(rhos) if rhos else 0.0
    n = len(critics)
    n_eff = n / (1 + (n - 1) * rho_bar) if (1 + (n - 1) * rho_bar) > 0 else float(n)
    # aggregation rules, Brown-Kuncheva decomposition (ties count as 'real': lenient)
    maj_ok = wmaj_ok = sp_ok = sp_n = 0
    avg_err, good, bad = [], 0.0, 0.0
    for t, vs in items:
        votes = [r for (r, _, _) in vs.values()]
        H = sum(votes) * 2 >= len(votes)
        d = sum(1 for r in votes if r != H) / len(votes)
        avg_err.append(sum(1 for r in votes if r != t) / len(votes))
        if H == t:
            maj_ok += 1
            good += d
        else:
            bad += d
        score = sum(w[c] * (1 if r else -1) for c, (r, _, _) in vs.items())
        wmaj_ok += 1 if (score >= 0) == t else 0
        fc = [f for (_, _, f) in vs.values() if f is not None]
        if fc:
            sp_n += 1
            sp_ok += 1 if ((sum(votes) / len(votes)) > statistics.fmean(fc)) == t else 0
    N = len(items)
    best = max(rows, key=lambda r: r["accuracy"])
    summary = {"decided_candidates": N, "critics": n, "mean_error_corr": rho_bar, "effective_panel_size": n_eff,
               "best_single_critic": best["critic"], "best_single_accuracy": best["accuracy"],
               "majority_accuracy": maj_ok / N, "weighted_majority_accuracy": wmaj_ok / N,
               "surprisingly_popular_accuracy": (sp_ok / sp_n) if sp_n else None,
               "avg_individual_error": statistics.fmean(avg_err), "good_diversity": good / N,
               "bad_diversity": bad / N, "majority_error": 1 - maj_ok / N}
    if a.json:
        print(json.dumps({"critics": rows, "pairs": pairs, "summary": summary}, indent=2))
        return
    emit(rows, ["critic", "family", "votes", "accuracy", "precision", "recall", "brier", "logodds_weight"], False,
         "Critics on decided candidates (truth = gate verdict)")
    if pairs:
        emit(pairs, ["pair", "shared", "error_corr"], False, "Pairwise error correlation")
    for k, v in summary.items():
        print(f"- {k}: {fmt(v)}")
    print("\nRead: effective_panel_size = n / (1 + (n-1) * mean_error_corr); a panel is worth at most about "
          "1/mean_error_corr independent critics. majority_error = avg_individual_error - good_diversity + "
          "bad_diversity (Brown-Kuncheva). Use the log-odds weights (Nitzan-Paroush) only for triage order; "
          "acceptance still needs the evidence gate.\n")


# ----------------------------------------------------------------------------- allocate


def posterior_prior(p, alpha, spent):
    """P(surface still holds a findable bug) after `spent` effort without a find (exponential detection)."""
    miss = math.exp(-alpha * spent)
    return p * miss / (1 - p + p * miss)


def water_fill(surfs, budget):
    """Maximise sum w*p*(1-exp(-a*x)) s.t. sum x = budget, x >= 0 (Koopman/Stone)."""
    def xs(lam):
        return [max(0.0, math.log(s["w"] * s["p"] * s["a"] / lam) / s["a"]) if s["w"] * s["p"] * s["a"] > lam else 0.0
                for s in surfs]
    hi = max(s["w"] * s["p"] * s["a"] for s in surfs)
    if hi <= 0 or budget <= 0:
        return [0.0] * len(surfs), hi
    lo = hi * 1e-12
    for _ in range(200):
        mid = math.sqrt(lo * hi)
        if sum(xs(mid)) > budget:
            lo = mid
        else:
            hi = mid
    return xs(hi), hi


def cmd_allocate(a):
    spec = load_any(a.surfaces)
    budget = float(a.budget if a.budget is not None else spec.get("budget", 0))
    surfs = []
    for s in spec["surfaces"]:
        p0, al = float(s["prior"]), float(s["detect"])
        if not (0 < p0 < 1) or al <= 0:
            sys.exit(f"{s.get('id')}: prior must be in (0,1) and detect > 0")
        pp = posterior_prior(p0, al, float(s.get("spent", 0)))
        surfs.append({"id": s["id"], "p0": p0, "p": pp, "a": al, "w": float(s.get("value", 1.0))})
    x, lam = water_fill(surfs, budget)
    rows = []
    for s, xi in zip(surfs, x):
        rows.append({"surface": s["id"], "prior": s["p0"], "posterior": s["p"], "detect": s["a"], "value": s["w"],
                     "allocate": xi, "share": xi / budget if budget else None,
                     "p_find": s["p"] * (1 - math.exp(-s["a"] * xi)),
                     "expected_value": s["w"] * s["p"] * (1 - math.exp(-s["a"] * xi))})
    rows.sort(key=lambda r: -r["allocate"])
    if a.json:
        print(json.dumps({"budget": budget, "marginal_value_per_unit": lam, "surfaces": rows}, indent=2))
        return
    emit(rows, ["surface", "prior", "posterior", "detect", "value", "allocate", "share", "p_find", "expected_value"],
         False, f"Search-theory allocation of {budget:g} effort units")
    print(f"Marginal value of one more unit of effort: {lam:.4g}. Stop spending when this falls below the cost of a "
          "unit. 'posterior' lowers the prior of surfaces already searched without a find; re-run after each round "
          "with updated 'spent'.\n")

# ----------------------------------------------------------------------------- main


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = p.add_subparsers(dest="cmd", required=True)

    def base(name, help_):
        q = sp.add_parser(name, help=help_)
        q.add_argument("findings", help="findings log (.jsonl)")
        q.add_argument("--runs", help="runs manifest (.jsonl)")
        q.add_argument("--json", action="store_true", help="machine-readable output")
        return q

    q = base("summary", "per-configuration metrics")
    q.set_defaults(fn=cmd_summary)
    q = base("credit", "Shapley credit for distinct confirmed bugs")
    q.add_argument("--by", default="agent", choices=["agent", "model_family", "model", "role", "team"])
    q.add_argument("--config")
    q.add_argument("--weight", default="none", choices=["none", "severity"])
    q.set_defaults(fn=cmd_credit)
    q = base("correlation", "correlation of missed planted bugs")
    q.add_argument("--by", default="model_family", choices=["agent", "model_family", "model", "role", "team"])
    q.add_argument("--config", nargs="*")
    q.set_defaults(fn=cmd_correlation)
    q = base("recapture", "estimate total and remaining bugs")
    q.add_argument("--by", default="run_id", help="what counts as an independent source (run_id, team, model_family)")
    q.add_argument("--config", nargs="*")
    q.add_argument("--target")
    q.add_argument("--planted-total", type=int, help="number of planted bugs present, for the calibration line")
    q.set_defaults(fn=cmd_recapture)
    q = base("partition", "complementarity vs selection")
    q.add_argument("--team", required=True, help="configuration id of the team")
    q.add_argument("--mono", nargs="+", required=True, help="member=CONFIG_ALONE pairs; member matches --by values")
    q.add_argument("--by", default="agent", choices=["agent", "model_family", "model", "role", "team"])
    q.add_argument("--share", nargs="*", help="member=budget_share pairs (default equal)")
    q.add_argument("--self-config", dest="self_config", help="config with N copies of the best member, same budget")
    q.set_defaults(fn=cmd_partition)
    q = base("skills", "skill main effects from swarm-style runs")
    q.add_argument("--metric", default="distinct", choices=["distinct", "real", "recall"])
    q.add_argument("--config", nargs="*")
    q.add_argument("--boot", type=int, default=1000)
    q.add_argument("--seed", type=int, default=7)
    q.set_defaults(fn=cmd_skills)
    q = base("select", "greedy budgeted team selection")
    q.add_argument("--budget", type=float, required=True)
    q.add_argument("--config", nargs="*")
    q.add_argument("--samples", type=int, default=200)
    q.add_argument("--seed", type=int, default=7)
    q.add_argument("--weight", default="none", choices=["none", "severity"])
    q.add_argument("--include-planted", action="store_true", help="count planted bugs (calibration benchmarks)")
    q.set_defaults(fn=cmd_select)
    q = base("tournament", "score competing red cells and the blue court")
    q.add_argument("--archive", help="archive JSON carried across rounds (read and updated)")
    q.add_argument("--penalty", type=float, default=0.5, help="points lost per rejected submission")
    q.set_defaults(fn=cmd_tournament)

    q = base("panel", "critic and jury panel diagnostics from per-critic votes")
    q.set_defaults(fn=cmd_panel)
    q = sp.add_parser("allocate", help="search-theory budget allocation across surfaces")
    q.add_argument("surfaces", help="YAML/JSON: budget + surfaces[id, prior, detect, value, spent]")
    q.add_argument("--budget", type=float)
    q.add_argument("--json", action="store_true")
    q.set_defaults(fn=cmd_allocate)

    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
