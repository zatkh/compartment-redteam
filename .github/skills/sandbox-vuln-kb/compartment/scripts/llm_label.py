#!/usr/bin/env python3
"""Retrieval-grounded LLM labeller (and model jury) for the compartment corpus.

Works with any OpenAI-compatible chat endpoint: vLLM, SGLang, llama.cpp server,
Ollama (/v1), or a hosted open-weight model. Standard library only.

    export CKB_LLM_BASE_URL=http://localhost:8000/v1  CKB_LLM_API_KEY=...  # key optional for local servers
    python llm_label.py --models qwen3-32b,gpt-oss-120b,llama-4-maverick --select low-confidence --limit 200
    python llm_label.py --dry-run --limit 1          # print one prompt, call nothing

For each record the prompt carries: the labelling instructions, the class and
archetype definitions retrieved for that advisory (BM25 over exports/rag),
up to four reviewed examples as few-shot demonstrations, and the advisory.
Output rows match labels/*_labels.jsonl so agreement.py and eval_harness.py
read them directly. With several models, a jury file adds the majority label
per field and flags records where no majority exists (route those to humans).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from export import SYSTEM, load_corpus, load_reviews, target, user_msg  # noqa: E402
from search import BM25  # noqa: E402

ALLOWED = {
    "archetype": {"C", "S", "I", None}, "category": {"process", "vm", "tee", "language", "intra", None}, "outcome": {"C", "A", "P", "V", None},
    "fan_out": {1, 2, 3, 4, None}, "direction": {"OUT", "IN", "LAT", "DEP", None},
    "attacker_position": {"B", "X", "U", None}, "threat_model": {"I", "G", "E", None},
}


def chat(base, key, model, messages, temperature=0.0):
    body = json.dumps({"model": model, "messages": messages, "temperature": temperature,
                       "response_format": {"type": "json_object"}}).encode()
    req = urllib.request.Request(base.rstrip("/") + "/chat/completions", data=body,
                                 headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {key}"} if key else {})})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.loads(r.read())["choices"][0]["message"]["content"]


def validate(out: dict, classes: set):
    errs = []
    if out.get("class") not in classes | {None}:
        errs.append(f"unknown class {out.get('class')}")
    for k, allowed in ALLOWED.items():
        if out.get(k) not in allowed:
            errs.append(f"bad {k}={out.get(k)}")
    return errs


def build_prompt(r, idx, shots):
    ctx = idx.search(f"{r['title']} {r['family']} {r['label'].get('evidence', '')}", 6, type="class")
    arc = idx.search(r["family"], 2, type="archetype")
    demo = []
    for s in shots:
        demo += [{"role": "user", "content": user_msg(s)}, {"role": "assistant", "content": json.dumps(target(s["label"]))}]
    context = "\n".join(f"[{c['id']}] {c['text']}" for c in arc + ctx)
    return ([{"role": "system", "content": SYSTEM + "\n\nDefinitions you may use:\n" + context}] + demo
            + [{"role": "user", "content": user_msg(r)}])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default=os.environ.get("CKB_LLM_MODEL", ""))
    ap.add_argument("--select", choices=["all", "unscored", "low-confidence", "review-sample"], default="low-confidence")
    ap.add_argument("--threshold", type=float, default=0.6)
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    base, key = os.environ.get("CKB_LLM_BASE_URL", ""), os.environ.get("CKB_LLM_API_KEY", "")
    corpus, reviews = load_corpus(), load_reviews()
    idx = BM25([json.loads(l) for l in open(ROOT / "exports" / "rag" / "chunks.jsonl")])
    classes = {json.loads(l)["meta"]["cls"] for l in open(ROOT / "exports" / "rag" / "chunks.jsonl") if '"type": "class"' in l}
    # few-shot demonstrations: reviewed records with their reviewed labels
    shots = []
    for r in corpus:
        if r["id"] in reviews and len(shots) < 4:
            s = json.loads(json.dumps(r))
            s["label"].update({k: v for k, v in reviews[r["id"]][0].items() if k in ("cls", "ol", "f", "dir")})
            shots.append(s)
    shot_ids = {s["id"] for s in shots}
    (ROOT / "labels" / "fewshot_ids.json").write_text(json.dumps(sorted(shot_ids)))  # eval_harness excludes these
    if a.select == "review-sample":
        pool = [r for r in corpus if r["id"] in reviews and r["id"] not in shot_ids]
    elif a.select == "unscored":
        pool = [r for r in corpus if not r["label"].get("cbss_level")]
    elif a.select == "low-confidence":
        pool = [r for r in corpus if r["label"].get("confidence", 0) < a.threshold]
    else:
        pool = corpus
    pool = pool[: a.limit]
    if a.dry_run:
        print(json.dumps(build_prompt(pool[0], idx, shots), indent=1)[:6000])
        print(f"\n[dry run] {len(pool)} records selected; models: {a.models or '(none set)'}")
        return
    models = [m for m in a.models.split(",") if m]
    if not (base and models):
        sys.exit("set CKB_LLM_BASE_URL and --models (or CKB_LLM_MODEL)")
    per_model = {}
    for m in models:
        rows = []
        for r in pool:
            try:
                raw = chat(base, key, m, build_prompt(r, idx, shots))
                out = json.loads(raw)
                errs = validate(out, classes)
            except Exception as e:  # noqa: BLE001
                out, errs = {}, [f"call/parse failed: {e}"]
            rows.append({"id": r["id"], "rater": f"llm:{m}", "boundary_relevant": out.get("boundary_relevant", True),
                         "cls": out.get("class"), "ol": out.get("outcome"), "f": out.get("fan_out"), "dir": out.get("direction"),
                         "ap": out.get("attacker_position"), "tm": out.get("threat_model"),
                         "evidence": out.get("evidence"), "rationale": out.get("rationale"), "errors": errs})
            time.sleep(0.2)
        fn = ROOT / "labels" / f"llm_{m.replace('/', '_')}_labels.jsonl"
        with open(fn, "w") as f:
            for row in rows:
                f.write(json.dumps(row) + "\n")
        per_model[m] = {row["id"]: row for row in rows}
        print(f"{m}: {len(rows)} labels -> {fn.name} ({sum(1 for r in rows if r['errors'])} with errors)")
    if len(models) > 1:
        jury = []
        for r in pool:
            row = {"id": r["id"], "rater": "jury:" + "+".join(models), "needs_human": False}
            for fld in ("cls", "ol", "f", "dir", "boundary_relevant"):
                votes = Counter(per_model[m][r["id"]].get(fld) for m in models)
                val, n = votes.most_common(1)[0]
                row[fld] = val if n > len(models) / 2 else None
                row["needs_human"] |= n <= len(models) / 2
            jury.append(row)
        with open(ROOT / "labels" / "jury_labels.jsonl", "w") as f:
            for row in jury:
                f.write(json.dumps(row) + "\n")
        print(f"jury: {sum(r['needs_human'] for r in jury)} of {len(jury)} records need a human decision")


if __name__ == "__main__":
    main()
