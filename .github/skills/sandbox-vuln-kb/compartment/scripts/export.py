#!/usr/bin/env python3
"""Build every downstream artefact from the taxonomy and the labelled corpus.

    python export.py            # all exports
    python export.py rag        # only retrieval chunks + graph

exports/rag/chunks.jsonl        one chunk per class, archetype, rule, record, KB work and KB product
exports/rag/graph_nodes.jsonl   typed nodes (archetype, family, class, violation, channel, record, product, work)
exports/rag/graph_edges.jsonl   typed edges for graph or hybrid retrieval
exports/sft/<status>/{train,dev,test,holdout_family}.jsonl   chat-format labelling examples
exports/sft/<status>/raft_train.jsonl                      same, with retrieved context and distractors (RAFT)
exports/eval/seed_eval.jsonl    reviewed examples for the evaluation harness
exports/eval/tasks.json         task definitions used by eval_harness.py

Label status: "silver" = rule labels (pipeline testing only, never final training),
"reviewed" = second-rater labels, "gold" = two human raters agreed or adjudicated.
"""
from __future__ import annotations

import argparse
import glob
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
KB = ROOT.parent / "kb"
sys.path.insert(0, str(HERE))

import yaml  # noqa: E402

TAX = yaml.safe_load(open(ROOT / "taxonomy" / "compartment_model.yaml"))
CLASSES = {c["code"]: c for c in TAX["classes"]}
ARC = TAX["archetypes"]
FAMS = TAX["families"]
FAM_ARC = {f: v["arc"] for f, v in FAMS.items()}
CATS = TAX["categories"]
TEE = TAX["tee"]
SYSTEM = ("You label vulnerabilities at compartment boundaries (sandboxes, VMs, microVMs, containers, "
          "TEEs in every form - enclaves, secure worlds/TrustZone, confidential VMs - Wasm, AI-agent sandboxes) with the "
          "compartment model. TEE is one category: its forms differ by granularity and security model, not by category. "
          "Return JSON only: "
          "boundary_relevant, category (process|vm|tee|language|intra), archetype (C Contain, S Shield, I Intra), class (one of the 32 codes), "
          "secondary (list), channel (G O E S L M), outcome (C A P V), fan_out (1-4), direction (OUT IN LAT DEP), "
          "attacker_position (B X U), threat_model (I G E), evidence (quote at most 25 words of the input), rationale "
          "(one sentence). Use only what the input states; use null when it does not say.")


def jl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return len(rows)


def load_corpus():
    return [json.loads(l) for l in open(ROOT / "corpus" / "pilot_corpus.jsonl")]


PRIORITY = [("gold", "gold"), ("reviewer", "reviewed"), ("jury", "model-jury"), ("llm_", "model")]


def load_reviews():
    """id -> list of label rows, best first: gold > human/assistant reviewer > model jury > single model."""
    out = {}
    files = sorted(glob.glob(str(ROOT / "labels" / "*_labels.jsonl")),
                   key=lambda f: next((i for i, (p, _) in enumerate(PRIORITY) if Path(f).name.startswith(p)), 99))
    for fn in files:
        status = next((st for p, st in PRIORITY if Path(fn).name.startswith(p)), "model")
        for l in open(fn):
            r = json.loads(l)
            r["_status"] = status
            out.setdefault(r["id"], []).append(r)
    return out


# ----------------------------------------------------------------------------- RAG
def taxonomy_chunks():
    ch = []
    for c in TAX["classes"]:
        arcs = [a for a in "CSI" if not (c["code"][0] == "E" and a in "CI")]
        ch.append({"id": f"class:{c['code']}", "text": (
            f"{c['code']} {c['name']}. Family: {c['family']}. Violation: {c['violation']}. Channel: {c['channel']}. "
            f"Thesis property broken: {c['thesis_property']}. Contract assumption: {c['assumption']}. "
            f"Public instance: {c['public_instance']}. Applies to archetypes: {', '.join(ARC[a]['name'] for a in arcs)}."),
            "meta": {"type": "class", "cls": c["code"], "family_letter": c["code"][0]}})
    for a, v in ARC.items():
        fl = [f for f, x in FAMS.items() if x["arc"] == a]
        ch.append({"id": f"archetype:{a}", "text": f"Archetype {v['name']} ({a}): {v['relation']}. Typical direction "
                   f"{v['typical_direction']}. Default for families: {', '.join(fl)}.", "meta": {"type": "archetype", "arc": a}})
    for c, v in CATS.items():
        fl = [f for f, x in FAMS.items() if x["category"] == c]
        ch.append({"id": f"category:{c}", "text": f"Compartment category {v['name']} ({c}). Mechanism: {v['mechanism']}. "
                   f"Default relation: {v['default_relation']}. {v.get('note', '')} Families: {', '.join(fl)}.",
                   "meta": {"type": "category", "cat": c}})
    ch.append({"id": "tee:definition", "text": "TEE definition: " + TEE["definition"] + " Forms: " +
               "; ".join(f"{k}: {v}" for k, v in TEE["forms"].items()) + ". Reach rule: " + TEE["reach_rule"],
               "meta": {"type": "category", "cat": "tee"}})
    for k, v in TEE["implementations"].items():
        ch.append({"id": f"tee_impl:{k}", "text": f"TEE implementation {k}: form {v['form']}; isolation root {v['root']}; "
                   f"reach {v['reach']}; untrusted {', '.join(v['untrusted'])}; memory protection {v['memory_protection']}; "
                   f"attestation {v['attestation']}; interface {v['interface']}. Sources: "
                   + ", ".join(TEE["implementation_sources"].get(k, [])),
                   "meta": {"type": "tee_impl", "cat": "tee", "form": v["form"]}})
    for k, v in TAX["structural_rules"].items():
        ch.append({"id": f"rule:{k}", "text": f"Structural rule {k}: {v}", "meta": {"type": "rule"}})
    cb = TAX["cbss"]
    ch.append({"id": "rule:cbss", "text": (
        "CBSS v0.2 severity. Base level from outcome x fan-out: " + "; ".join(f"{k}={v}" for k, v in cb["base_table"].items())
        + ". Outcome levels: " + "; ".join(f"{k} {v}" for k, v in cb["outcome_levels"].items())
        + ". Fan-out: " + "; ".join(f"F{k} {v}" for k, v in cb["fan_out"].items()) + ". " + cb["reductions"]
        + ". Tiers: " + ", ".join(f"{k} {v}" for k, v in cb["tiers"].items()) + "."), "meta": {"type": "rule"}})
    for k, v in TAX["violations"].items():
        ch.append({"id": f"violation:{k}", "text": f"Violation {k}: {v}", "meta": {"type": "rule"}})
    return ch


def record_chunk(r, review=None):
    lab = dict(r["label"])
    status = "silver"
    if review:
        lab.update({k: v for k, v in review.items() if k in ("cls", "ol", "f", "dir", "boundary_relevant") and v is not None})
        status = review.get("_status", "reviewed")
    c = CLASSES.get(lab.get("cls") or "", {})
    txt = (f"{r['id']} ({r.get('product')}, family {r['family']}, archetype {ARC.get(lab.get('arc'), {}).get('name', '?')}). "
           f"{r['title']}. Evidence: {lab.get('evidence', '')[:240]} "
           f"Labels ({status}): class {lab.get('cls')} {c.get('name', '')}; outcome {lab.get('ol')}; fan-out {lab.get('f')}; "
           f"direction {lab.get('dir')}; CBSS {lab.get('cbss_vector')} tier {lab.get('cbss_tier')}. Source: {r.get('url')}")
    return {"id": f"record:{r['id']}", "text": txt, "meta": {
        "type": "record", "family": r["family"], "arc": lab.get("arc"), "cls": lab.get("cls"), "ol": lab.get("ol"),
        "tier": lab.get("cbss_tier"), "source": r["source"], "published": r.get("published"), "label_status": status,
        "url": r.get("url")}}


def kb_chunks():
    ch = []
    for fn in sorted(glob.glob(str(KB / "works" / "*.yaml"))):
        d = yaml.safe_load(open(fn))
        ch.append({"id": f"work:{d['id']}", "text": (
            f"{d.get('title')} ({d.get('year')}, {d.get('venue') or d.get('kind')}). {d.get('summary', '')} "
            f"Unique: {d.get('unique', '')}. Interface: {d.get('interface_text', '')}. Layers: {', '.join(d.get('layer') or [])}. "
            f"Links: {' '.join((d.get('links') or [])[:2])}"),
            "meta": {"type": "work", "kind": d.get("kind"), "url": (d.get("links") or [None])[0]}})
    for fn in sorted(glob.glob(str(KB / "products" / "*.yaml"))):
        d = yaml.safe_load(open(fn))
        if d.get("internal"):
            continue
        iso = d.get("isolation") or {}
        ch.append({"id": f"product:{d['id']}", "text": (
            f"{d.get('name')} ({d.get('kind')}). Isolation: {iso.get('mechanism', '')}. Layers: {', '.join(d.get('layer') or [])}. "
            f"Attack surface: {', '.join(d.get('attack_surface') or [])}. Repo: {d.get('repo') or ''} Licence: {d.get('license') or ''}"),
            "meta": {"type": "product", "url": d.get("repo")}})
    return ch


def graph(corpus, reviews):
    nodes, edges = [], []
    for a, v in ARC.items():
        nodes.append({"id": f"archetype:{a}", "type": "archetype", "name": v["name"]})
    for c, v in CATS.items():
        nodes.append({"id": f"category:{c}", "type": "category", "name": v["name"]})
    for fm, d in TEE["forms"].items():
        nodes.append({"id": f"tee_form:{fm}", "type": "tee_form", "name": fm, "desc": d})
        edges.append({"src": f"tee_form:{fm}", "dst": "category:tee", "rel": "form_of"})
    for k, v in TEE["implementations"].items():
        nodes.append({"id": f"tee_impl:{k}", "type": "tee_impl", "name": k, **{x: v[x] for x in ("root", "reach", "attestation")}})
        edges.append({"src": f"tee_impl:{k}", "dst": f"tee_form:{v['form']}", "rel": "has_form"})
    for f, a in FAM_ARC.items():
        nodes.append({"id": f"family:{f}", "type": "family", "name": f})
        edges.append({"src": f"family:{f}", "dst": f"archetype:{a}", "rel": "has_archetype"})
        edges.append({"src": f"family:{f}", "dst": f"category:{FAMS[f]['category']}", "rel": "in_category"})
        if FAMS[f].get("form") in TEE["forms"]:
            edges.append({"src": f"family:{f}", "dst": f"tee_form:{FAMS[f]['form']}", "rel": "has_form"})
    for k in TAX["violations"]:
        nodes.append({"id": f"violation:{k}", "type": "violation"})
    for k in TAX["channels"]:
        nodes.append({"id": f"channel:{k}", "type": "channel"})
    for c in TAX["classes"]:
        nodes.append({"id": f"class:{c['code']}", "type": "class", "name": c["name"]})
        for v in [x.strip() for x in c["violation"].replace("(internal)", "").split("/") if x.strip().startswith("V")]:
            edges.append({"src": f"class:{c['code']}", "dst": f"violation:{v}", "rel": "violates"})
        for chn in [x.strip() for x in c["channel"].split("/") if x.strip() in TAX["channels"]]:
            edges.append({"src": f"class:{c['code']}", "dst": f"channel:{chn}", "rel": "enters_via"})
    for r in corpus:
        lab = dict(r["label"])
        for rv in reviews.get(r["id"], [])[:1]:
            lab.update({k: v for k, v in rv.items() if k in ("cls", "ol", "f", "dir") and v is not None})
        rid = f"record:{r['id']}"
        nodes.append({"id": rid, "type": "record", "name": r["title"][:120], "tier": lab.get("cbss_tier"), "url": r.get("url")})
        edges.append({"src": rid, "dst": f"family:{r['family']}", "rel": "in_family"})
        if lab.get("cls"):
            edges.append({"src": rid, "dst": f"class:{lab['cls']}", "rel": "instance_of"})
        for s in lab.get("cls_secondary") or []:
            edges.append({"src": rid, "dst": f"class:{s}", "rel": "also_instance_of"})
        for al in r.get("aliases") or []:
            edges.append({"src": rid, "dst": f"cve:{al}", "rel": "alias"})
    return nodes, edges


# ----------------------------------------------------------------------------- SFT / RAFT
def target(lab):
    return {"boundary_relevant": lab.get("boundary_relevant", True), "category": lab.get("cat"), "archetype": lab.get("arc"), "class": lab.get("cls"),
            "secondary": lab.get("cls_secondary") or [], "channel": lab.get("ch"), "outcome": lab.get("ol"),
            "fan_out": lab.get("f"), "direction": lab.get("dir"), "attacker_position": lab.get("ap"),
            "threat_model": lab.get("tm"), "evidence": (lab.get("evidence") or "")[:200],
            "rationale": f"Mechanism cue matched class {lab.get('cls')}; outcome from {lab.get('ol_basis')}."}


def user_msg(r):
    return (f"Product: {r.get('product')} (family: {r['family']})\nTitle: {r['title']}\n"
            f"Vendor text excerpt: {r['label'].get('evidence', '')}\nVendor severity: {r.get('vendor_severity')}")


def split_of(r):
    fam_hold = (r.get("category") or r["label"].get("cat")) == "tee"   # hold out the whole TEE category (all forms)
    if fam_hold:
        return "holdout_family"
    d = (r.get("published") or "")[:4]
    if not d.isdigit():
        return "train"
    y = int(d)
    return "train" if y < 2023 else ("dev" if y == 2023 else "test")


def sft(corpus, reviews, bm):
    rng = random.Random(7)
    by = {"train": [], "dev": [], "test": [], "holdout_family": []}
    raft = []
    tax = taxonomy_chunks()
    for r in corpus:
        lab = dict(r["label"])
        status = "silver"
        if r["id"] in reviews:
            rv = reviews[r["id"]][0]
            lab.update({k: v for k, v in rv.items() if k in ("cls", "ol", "f", "dir", "boundary_relevant")})
            status = rv.get("_status", "reviewed")
        if not lab.get("cls"):
            continue
        ex = {"messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user_msg(r)},
                           {"role": "assistant", "content": json.dumps(target(lab))}],
              "meta": {"id": r["id"], "family": r["family"], "label_status": status, "split": split_of(r)}}
        by[split_of(r)].append(ex)
        if split_of(r) == "train":
            hits = [h for h in bm.search(r["title"] + " " + r["family"], 6, type="class")]
            oracle = next((t for t in tax if t["id"] == f"class:{lab['cls']}"), None)
            distract = [h for h in hits if h["id"] != f"class:{lab['cls']}"][:3]
            ctx = ([oracle] if oracle and rng.random() < 0.8 else []) + distract  # RAFT: oracle present in ~80% of examples
            rng.shuffle(ctx)
            raft.append({"messages": [{"role": "system", "content": SYSTEM},
                                      {"role": "user", "content": "Context:\n" + "\n".join(f"[{c['id']}] {c['text']}" for c in ctx)
                                       + "\n\n" + user_msg(r)},
                                      {"role": "assistant", "content": json.dumps(target(lab))}],
                         "meta": {"id": r["id"], "oracle_in_context": bool(oracle and oracle in ctx), "label_status": status}})
    return by, raft


TASKS = {
    "T1_class": {"desc": "Predict the primary compartment class (32-way) for an advisory.", "metric": "accuracy, macro-F1, Cohen's kappa vs gold"},
    "T2_family": {"desc": "Predict the class family (8-way).", "metric": "accuracy, kappa"},
    "T3_cbss": {"desc": "Predict outcome level, fan-out and direction; derive the CBSS tier.", "metric": "per-field accuracy; tier exact and within-one; mean absolute tier error"},
    "T4_relevance": {"desc": "Decide whether the advisory crosses a compartment boundary.", "metric": "precision, recall"},
    "T5_retrieval": {"desc": "Given an advisory, retrieve the right class definition and two analogous records.", "metric": "recall@5 of the gold class chunk; analogue precision judged by raters"},
    "T6_variant": {"desc": "Given a seed record, propose variant targets in other families that expose the same class.", "metric": "rater rubric (plausible, testable, cites a public source); no automatic score"},
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("what", nargs="?", default="all", choices=["all", "rag", "sft", "eval"])
    a = ap.parse_args()
    corpus, reviews = load_corpus(), load_reviews()
    out = ROOT / "exports"
    rev1 = {k: v[0] for k, v in reviews.items()}
    chunks = taxonomy_chunks() + [record_chunk(r, rev1.get(r["id"])) for r in corpus] + kb_chunks()
    if a.what in ("all", "rag"):
        print("chunks", jl(out / "rag" / "chunks.jsonl", chunks))
        n, e = graph(corpus, reviews)
        print("nodes", jl(out / "rag" / "graph_nodes.jsonl", n), "edges", jl(out / "rag" / "graph_edges.jsonl", e))
    if a.what in ("all", "sft"):
        from search import BM25
        bm = BM25(chunks)
        by, raft = sft(corpus, reviews, bm)
        for split, rows in by.items():
            print("sft", split, jl(out / "sft" / "silver" / f"{split}.jsonl", rows))
        print("raft", jl(out / "sft" / "silver" / "raft_train.jsonl", raft))
        gold = {k: [r for r in v if r["meta"]["label_status"] == "gold"] for k, v in by.items()}
        if any(gold.values()):
            for split, rows in gold.items():
                print("sft gold", split, jl(out / "sft" / "gold" / f"{split}.jsonl", rows))
    if a.what in ("all", "eval"):
        seed = []
        cmap = {r["id"]: r for r in corpus}
        for rid, rv in reviews.items():
            r = cmap.get(rid)
            if not r:
                continue
            seed.append({"id": rid, "input": user_msg(r), "family": r["family"], "gold": {k: rv[0].get(k) for k in ("boundary_relevant", "cls", "ol", "f", "dir")},
                         "gold_status": rv[0]["_status"] if rv[0]["_status"] == "gold" else
                         f"{rv[0]['_status']} - confirm with two human raters before reporting"})
        print("seed_eval", jl(out / "eval" / "seed_eval.jsonl", seed))
        (out / "eval" / "tasks.json").write_text(json.dumps(TASKS, indent=2))


if __name__ == "__main__":
    main()
