#!/usr/bin/env python3
"""Dependency-free hybrid-ready retrieval over exports/rag/chunks.jsonl.

BM25 (Robertson & Zaragoza) with metadata filters. It is the lexical half of a
hybrid retriever: plug an embedding index in beside it (see README) and fuse the
two rankings with reciprocal-rank fusion, which `rrf()` implements.

    python search.py "virtio descriptor length guest to host" --type record --k 5
    python search.py "double fetch shared memory enclave" --arc S
"""
from __future__ import annotations

import argparse
import json
import math
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOK = re.compile(r"[a-z0-9][a-z0-9_.+-]*")


SUFFIXES = ("ations", "ation", "ions", "ion", "ings", "ing", "ers", "ies", "es", "ed", "er", "s")


def stem(w: str) -> str:
    """Crude suffix stripping so 'injects', 'injection' and 'injected' meet."""
    if len(w) <= 4 or not w.isalpha():
        return w
    for suf in SUFFIXES:
        if w.endswith(suf) and len(w) - len(suf) >= 4:
            return w[: -len(suf)]
    return w


def tokens(t: str):
    return [stem(w) for w in TOK.findall((t or "").lower())]


class BM25:
    def __init__(self, docs, k1=1.4, b=0.75):
        self.docs = docs
        self.tf = [Counter(tokens(d["text"])) for d in docs]
        self.len = [sum(t.values()) for t in self.tf]
        self.avg = sum(self.len) / max(1, len(self.len))
        df = Counter()
        for t in self.tf:
            df.update(t.keys())
        n = len(docs)
        self.idf = {w: math.log(1 + (n - c + 0.5) / (c + 0.5)) for w, c in df.items()}
        self.k1, self.b = k1, b

    def score(self, q, i):
        tf, L = self.tf[i], self.len[i]
        s = 0.0
        for w in q:
            if w in tf:
                f = tf[w]
                s += self.idf.get(w, 0) * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * L / self.avg))
        return s

    def search(self, query, k=8, **filters):
        q = tokens(query)
        hits = []
        for i, d in enumerate(self.docs):
            m = d.get("meta", {})
            if any(v and str(m.get(f)) != str(v) for f, v in filters.items()):
                continue
            s = self.score(q, i)
            if s > 0:
                hits.append((s, i))
        hits.sort(reverse=True)
        return [dict(self.docs[i], score=round(s, 3)) for s, i in hits[:k]]


def rrf(*rankings, k=60):
    """Reciprocal-rank fusion of several ranked lists of chunk ids."""
    score = Counter()
    for r in rankings:
        for rank, cid in enumerate(r):
            score[cid] += 1.0 / (k + rank + 1)
    return [cid for cid, _ in score.most_common()]


def load(path=None):
    p = Path(path) if path else ROOT / "exports" / "rag" / "chunks.jsonl"
    return BM25([json.loads(l) for l in open(p)])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("query")
    ap.add_argument("--k", type=int, default=8)
    ap.add_argument("--type", help="class | archetype | category | tee_impl | rule | record | work | product")
    ap.add_argument("--arc", help="C | S | D | I")
    ap.add_argument("--family")
    ap.add_argument("--cls")
    ap.add_argument("--chunks")
    a = ap.parse_args()
    idx = load(a.chunks)
    for h in idx.search(a.query, a.k, type=a.type, arc=a.arc, family=a.family, cls=a.cls):
        print(f"{h['score']:6.2f}  {h['id']:<32} {h['text'][:150]}")
