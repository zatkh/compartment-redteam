#!/usr/bin/env python3
"""Inter-rater agreement for compartment labels (Cohen's kappa per field).

    python agreement.py corpus/pilot_corpus.jsonl labels/reviewer_b_labels.jsonl [--a-field label]

Rater A is read from the corpus (record["label"]), rater B from a JSONL file of
{"id", "cls", "ol", "f", "dir", "boundary_relevant"} rows. Records that either
rater marks as not boundary-relevant are reported separately.
Kappa: Cohen (1960); bands: Landis & Koch (1977).
"""
from __future__ import annotations

import argparse
import json
from collections import Counter

FAMILY = lambda c: c[0] if c else None  # noqa: E731  (G1 -> G)


def kappa(pairs):
    pairs = [(a, b) for a, b in pairs]
    n = len(pairs)
    if n == 0:
        return None, 0, None
    po = sum(a == b for a, b in pairs) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum(ca[k] * cb.get(k, 0) for k in ca) / (n * n)
    k = None if pe == 1 else (po - pe) / (1 - pe)
    return k, n, po


def band(k):
    if k is None:
        return "n/a"
    for lim, name in ((0.0, "poor"), (0.2, "slight"), (0.4, "fair"), (0.6, "moderate"), (0.8, "substantial")):
        if k <= lim:
            return name
    return "almost perfect"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus")
    ap.add_argument("rater_b")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    A = {}
    for line in open(a.corpus):
        r = json.loads(line)
        A[r["id"]] = r["label"]
    B = [json.loads(l) for l in open(a.rater_b)]
    both = [(A[b["id"]], b) for b in B if b["id"] in A]
    rel = [(x, y) for x, y in both if x.get("boundary_relevant", True) and y.get("boundary_relevant", True)]
    out = {"n_sample": len(both), "n_both_relevant": len(rel),
           "relevance_disagreements": [y["id"] for x, y in both if x.get("boundary_relevant", True) != y.get("boundary_relevant", True)]}
    fields = {
        "class (32-way)": lambda r: r.get("cls"),
        "class family (8-way)": lambda r: FAMILY(r.get("cls")),
        "outcome level": lambda r: r.get("ol"),
        "fan-out": lambda r: r.get("f"),
        "direction": lambda r: r.get("dir"),
    }
    res = {}
    for name, get in fields.items():
        pairs = [(get(x), get(y)) for x, y in rel if get(x) is not None and get(y) is not None]
        k, n, po = kappa(pairs)
        res[name] = {"kappa": None if k is None else round(k, 3), "agreement": None if po is None else round(po, 3),
                     "n": n, "band": band(k)}
    out["fields"] = res
    # most frequent class confusions
    conf = Counter((x.get("cls"), y.get("cls")) for x, y in rel if x.get("cls") != y.get("cls"))
    out["top_class_confusions"] = [{"rules": a_, "reviewer": b_, "count": c} for (a_, b_), c in conf.most_common(10)]
    if a.json:
        print(json.dumps(out, indent=2))
        return
    print(f"sample {out['n_sample']}, both boundary-relevant {out['n_both_relevant']}")
    print("| Field | Cohen's kappa | Raw agreement | n | Band |\n|---|---|---|---|---|")
    for name, r in res.items():
        print(f"| {name} | {r['kappa']} | {r['agreement']} | {r['n']} | {r['band']} |")
    print("\nTop class confusions (rules -> reviewer):", out["top_class_confusions"])


if __name__ == "__main__":
    main()
