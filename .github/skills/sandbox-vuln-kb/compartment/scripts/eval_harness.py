#!/usr/bin/env python3
"""Score one or more prediction files against the evaluation set.

    python eval_harness.py exports/eval/seed_eval.jsonl \
        runs/zero_shot.jsonl runs/skill_only.jsonl runs/rag.jsonl runs/lora.jsonl runs/lora_rag.jsonl

Each prediction file is JSONL with {"id", "cls", "ol", "f", "dir", "boundary_relevant"}
(the labels/*.jsonl format). The run name is the file stem. Output: one row per
run with class accuracy, macro-F1, kappa, family accuracy, per-field accuracy,
CBSS tier exact / within-one / mean absolute error, and coverage (share of gold
items the run answered). Use the same gold file and the same split for every
approach you compare.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from agreement import kappa  # noqa: E402
from cbss import BASE  # noqa: E402


def level(ol, f):
    if ol not in BASE or f not in (1, 2, 3, 4):
        return None
    return BASE[ol][f - 1]


def macro_f1(pairs):
    labels = {g for g, _ in pairs} | {p for _, p in pairs}
    f1s = []
    for c in labels:
        tp = sum(1 for g, p in pairs if g == c and p == c)
        fp = sum(1 for g, p in pairs if g != c and p == c)
        fn = sum(1 for g, p in pairs if g == c and p != c)
        if tp + fp + fn == 0:
            continue
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1s.append(0.0 if prec + rec == 0 else 2 * prec * rec / (prec + rec))
    return sum(f1s) / len(f1s) if f1s else None


def score(gold, pred):
    rows = [(g, pred.get(g["id"], {})) for g in gold if g["gold"].get("boundary_relevant", True) and g["gold"].get("cls")]
    n = len(rows)
    answered = [(g, p) for g, p in rows if p.get("cls")]
    cls_pairs = [(g["gold"]["cls"], p.get("cls") or "NONE") for g, p in rows]
    k, _, acc = kappa(cls_pairs)
    fam_acc = sum(1 for g, p in rows if (p.get("cls") or " ")[0] == g["gold"]["cls"][0]) / n if n else None
    res = {"n_gold": n, "coverage": round(len(answered) / n, 3) if n else None,
           "class_acc": round(acc, 3) if acc is not None else None, "class_macro_f1": round(macro_f1(cls_pairs) or 0, 3),
           "class_kappa": round(k, 3) if k is not None else None, "family_acc": round(fam_acc, 3) if fam_acc is not None else None}
    for fld in ("ol", "f", "dir"):
        pr = [(g["gold"].get(fld), p.get(fld)) for g, p in rows if g["gold"].get(fld) is not None]
        res[f"{fld}_acc"] = round(sum(a == b for a, b in pr) / len(pr), 3) if pr else None
    lv = [(level(g["gold"].get("ol"), g["gold"].get("f")), level(p.get("ol"), p.get("f"))) for g, p in rows]
    lv = [(a, b) for a, b in lv if a is not None]
    if lv:
        res["tier_exact"] = round(sum(1 for a, b in lv if a == b) / len(lv), 3)
        res["tier_within_one"] = round(sum(1 for a, b in lv if b is not None and abs(a - b) <= 1) / len(lv), 3)
        res["tier_mae"] = round(sum(abs(a - (b if b is not None else 0)) for a, b in lv) / len(lv), 3)
    return res


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    gold = [json.loads(l) for l in open(sys.argv[1])]
    shots = HERE.parent / "labels" / "fewshot_ids.json"
    if shots.exists():  # never score a model on its own few-shot demonstrations
        drop = set(json.loads(shots.read_text()))
        gold = [g for g in gold if g["id"] not in drop]
        print(f"(excluding {len(drop)} few-shot demonstration records from the gold set)")
    cols = ["n_gold", "coverage", "class_acc", "class_macro_f1", "class_kappa", "family_acc", "ol_acc", "f_acc", "dir_acc",
            "tier_exact", "tier_within_one", "tier_mae"]
    print("| run | " + " | ".join(cols) + " |\n|---|" + "---|" * len(cols))
    for fn in sys.argv[2:]:
        pred = {}
        for l in open(fn):
            r = json.loads(l)
            if "label" in r:  # a corpus file: use its labels as the prediction
                r = {"id": r["id"], **{k: r["label"].get(k) for k in ("cls", "ol", "f", "dir", "boundary_relevant")}}
            pred[r["id"]] = r
        s = score(gold, pred)
        print(f"| {Path(fn).stem} | " + " | ".join(str(s.get(c)) for c in cols) + " |")


if __name__ == "__main__":
    main()
