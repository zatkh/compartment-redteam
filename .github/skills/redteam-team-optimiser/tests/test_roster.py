#!/usr/bin/env python3
"""Offline self-test: python redteam-team-optimiser/tests/test_roster.py (from the package root)."""
import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "scripts"))
import roster as ro  # noqa: E402
import team_opt as to  # noqa: E402

S = str(HERE / "scripts" / "roster.py")
TO = str(HERE / "scripts" / "team_opt.py")
ROSTER = HERE / "templates" / "open-models.yaml"
R = ro.load(ROSTER)
USABLE = ("cleared", "conditional")


def cli(*args):
    return subprocess.run([sys.executable, S, *args], capture_output=True, text=True)


def run_json(*args):
    out = cli(*args, "--json")
    assert out.returncode == 0, (args, out.stderr)
    return json.loads(out.stdout)


def test_roster_fields_and_links():
    ids = set()
    classes = set(R["scoring"]["licence_scores"]) | {"not-cleared"}
    for m in R["models"]:
        assert m["id"] not in ids, m["id"]
        ids.add(m["id"])
        lic = m["licence"]
        assert lic["status"] in ("cleared", "conditional", "not-cleared", "unavailable"), m["id"]
        assert lic["class"] in classes, m["id"]
        assert isinstance(lic.get("aup_restricts_exploit_code"), bool), m["id"]
        assert m["family"] == m["family"].lower()
        assert float(m["active_b"]) <= float(m["total_b"]) and float(m["footprint_gb"]) > 0
        for url in (m.get("links") or {}).values():
            assert str(url).startswith("https://"), (m["id"], url)
        if lic["status"] in USABLE:
            assert (m.get("links") or {}).get("weights"), m["id"]
            assert lic.get("conditions"), m["id"]


def test_percentiles_ties_and_single():
    p = ro.percentiles({"a": 1, "b": 2, "c": 2, "d": 3})
    assert p["a"] == 0 and p["d"] == 1 and p["b"] == p["c"] == 0.5
    assert ro.percentiles({"x": 5}) == {"x": 1.0}


def test_scores_bounded_sorted_and_usable_only():
    rows, w = ro.score(R)
    assert abs(sum(w) - 1) < 1e-9
    meta = ro.by_id(R)
    for r in rows:
        for k in ("capability", "security", "efficiency", "licence_score", "score"):
            assert 0 <= r[k] <= 1, (r["id"], k)
        assert meta[r["id"]]["licence"]["status"] in USABLE
        assert meta[r["id"]].get("kind", "general") == "general"
    scores = [r["score"] for r in rows]
    assert scores == sorted(scores, reverse=True)
    names = {r["id"] for r in rows}
    assert "kimi-k3.1-pro" not in names and "hy4" not in names and "apex-flash-1" not in names


def test_weights_are_normalised():
    a, _ = ro.score(R, [2, 1.5, 0.75, 0.75])
    b, _ = ro.score(R)
    assert [r["id"] for r in a] == [r["id"] for r in b]


def test_portfolio_rules_on_roster():
    rows, _ = ro.score(R)
    picks, _ = ro.portfolio(R, rows)
    assert len(picks) == int(R["scoring"]["portfolio"]["size"])
    fam = {}
    for p in picks:
        fam.setdefault(p["family"], []).append(p)
    for f, ps in fam.items():
        assert len(ps) <= int(R["scoring"]["portfolio"]["max_per_family"]), f
        assert len({p["size_class"] for p in ps}) == len(ps), f
    assert [p["pick"] for p in picks] == list(range(1, len(picks) + 1))


def model(i, fam, gb, aa):
    return {"id": i, "name": i, "maker": "m", "family": fam, "kind": "general", "total_b": 100, "active_b": 10,
            "footprint_gb": gb, "modalities": ["text"], "links": {"weights": "https://example.org/" + i},
            "licence": {"name": "MIT", "class": "open", "status": "cleared", "aup_restricts_exploit_code": False,
                        "conditions": "none"},
            "evidence": {"aa_index": aa}}


def test_portfolio_rule_synthetic():
    r = {"scoring": copy.deepcopy(R["scoring"]),
         "models": [model("a1", "a", 50, 40), model("a2", "a", 60, 39), model("a3", "a", 500, 38),
                    model("a4", "a", 2000, 37), model("b1", "b", 50, 10)]}
    r["scoring"]["portfolio"] = {"size": 3, "max_per_family": 2}
    r["scoring"]["weights"] = {"capability": 1.0, "security": 0.0, "efficiency": 0.0, "licence": 0.0}
    rows, _ = ro.score(r)
    picks, skipped = ro.portfolio(r, rows)
    assert [p["id"] for p in picks] == ["a1", "a3", "b1"], picks
    why = {s["id"]: s["reason"] for s in skipped}
    assert "same family and size class" in why["a2"] and "already has 2" in why["a4"]


def test_fit_keeps_use_policy_models_out_of_poc_and_assigns():
    meta = ro.by_id(R)
    spec, excluded = ro.fit_spec(R)
    assert excluded
    for mid, f in spec["fit"].items():
        if meta[mid]["licence"]["aup_restricts_exploit_code"]:
            assert "poc-builder" not in f, mid
        assert all(0.25 <= v <= 0.75 for v in f.values()), mid
    spec2, ex2 = ro.fit_spec(R, allow_aup_poc=True)
    assert not ex2 and all("poc-builder" in f for f in spec2["fit"].values())
    out = to.assign_team(spec)
    assert out["filled"] == out["slots"]
    prod = set(out["producer_families"])
    for row in out["assignment"]:
        if row["group"] == "reviewer":
            assert row["family"] not in prod
        if row["role"] == "poc-builder":
            assert not meta[row["model"]]["licence"]["aup_restricts_exploit_code"]


def test_pool_runs_in_compose():
    spec = ro.pool_spec(R)
    assert len(spec["candidates"]) == int(R["scoring"]["portfolio"]["size"])
    for c in spec["candidates"]:
        assert set(c["detect"]) == {x["id"] for x in spec["cells"]}
        assert 0 < min(c["detect"].values()) <= max(c["detect"].values()) < 1
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "pool.json"
        p.write_text(json.dumps(spec), encoding="utf-8")
        out = subprocess.run([sys.executable, TO, "compose", str(p), "--enumerate", "2", "--json"],
                             capture_output=True, text=True)
        assert out.returncode == 0, out.stderr
        res = json.loads(out.stdout)
        assert res["spent"] <= spec["budget"] + 1e-9 and res["J"] >= res["best_single_J"] - 1e-9


def test_choose_rejects_unscored_or_unknown():
    for bad in ("apex-flash-1", "kimi-k3.1-pro", "no-such-model"):
        out = cli("fit", "--models", bad)
        assert out.returncode != 0, bad


def test_cli_list_filters():
    meta = ro.by_id(R)
    small = run_json("list", "--max-vram", "100")
    assert small and all(r["weights_gb"] <= 100 for r in small)
    poc = run_json("list", "--role", "poc-builder", "--picks")
    assert poc and all(not meta[r["id"]]["licence"]["aup_restricts_exploit_code"] for r in poc)
    allr = run_json("list", "--status", "all")
    assert any(r["status"] == "not-cleared" for r in allr) and len(allr) == len(R["models"])
    img = run_json("list", "--modality", "image")
    assert img and all("image" in r["inputs"] for r in img)
    usable = run_json("list")
    assert all(r["status"] in USABLE for r in usable)


def test_cli_rank_show_markdown():
    out = run_json("rank", "--sensitivity")
    assert len(out["picks"]) == int(R["scoring"]["portfolio"]["size"])
    assert out["sensitivity"]["sets"] == 1 + len(R["scoring"]["sensitivity"])
    top = run_json("show", out["picks"][0])
    assert top["computed"]["rank"] == 1
    md = cli("markdown", "--section", "picks")
    assert md.returncode == 0 and md.stdout.count("https://huggingface.co/") >= len(out["picks"])
    assert cli("show", "no-such-model").returncode != 0
    for args in (["rank"], ["list"], ["markdown"], ["fit"], ["pool"]):
        assert cli(*args).returncode == 0, args


def test_examples_match_generator():
    import yaml  # type: ignore
    fit = yaml.safe_load((HERE / "examples" / "fit.open-models.yaml").read_text(encoding="utf-8"))
    pool = yaml.safe_load((HERE / "examples" / "pool.open-models.yaml").read_text(encoding="utf-8"))
    assert fit == ro.fit_spec(R)[0], "regenerate: python scripts/roster.py fit --out examples/fit.open-models.yaml"
    assert pool == ro.pool_spec(R), "regenerate: python scripts/roster.py pool --out examples/pool.open-models.yaml"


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
