#!/usr/bin/env python3
"""Compile kb/**/*.yaml into build/kb.sqlite (tables + FTS5) and build/KB_SUMMARY.md.

Usage: python scripts/build_index.py [--include-internal] [--private DIR] [--out build/kb.sqlite]

By default records with `internal: true`, all findings and any private priorities are EXCLUDED
so the index can be shared; pass --include-internal for a private build. Private records come from
an optional overlay folder (env SVKB_PRIVATE_DIR, or --private DIR) kept outside this package.
"""
import json
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path

from kb_common import INDEX_PATH, ROOT, iter_records, taxonomy

FACETS = ["layer", "interface", "violated_assumption", "boundary", "root_cause",
          "discovery_method", "primitive", "attack_surface"]

DDL = """
CREATE TABLE products(id TEXT PRIMARY KEY, name TEXT, kind TEXT, owner TEXT, internal INT, status TEXT,
  priority INT, repo TEXT, json TEXT);
CREATE TABLE vulns(id TEXT PRIMARY KEY, status TEXT, date TEXT, title TEXT, summary TEXT, kev INT,
  epss REAL, exploit_status TEXT, unverified INT, json TEXT);
CREATE TABLE works(id TEXT PRIMARY KEY, kind TEXT, role TEXT, title TEXT, year INT, venue TEXT,
  summary TEXT, uniq TEXT, agent_pluggable TEXT, repos TEXT, license TEXT, internal INT, unverified INT, json TEXT);
CREATE TABLE findings(id TEXT PRIMARY KEY, state TEXT, target TEXT, hypothesis TEXT, json TEXT);
CREATE TABLE tags(rtype TEXT, rid TEXT, facet TEXT, value TEXT);
CREATE TABLE links(src_type TEXT, src_id TEXT, rel TEXT, dst_type TEXT, dst_id TEXT);
CREATE TABLE aliases(alias TEXT, rid TEXT);
CREATE VIRTUAL TABLE fts USING fts5(rid UNINDEXED, rtype UNINDEXED, title, body, tokenize='porter unicode61');
CREATE INDEX tags_fv ON tags(facet, value);
CREATE INDEX tags_r ON tags(rtype, rid);
CREATE INDEX links_s ON links(src_type, src_id);
CREATE INDEX links_d ON links(dst_type, dst_id);
"""


def _j(rec):
    return json.dumps({k: v for k, v in rec.items() if not k.startswith("_")}, ensure_ascii=False, default=str)


def _text(rec, keys):
    out = []
    for k in keys:
        v = rec.get(k)
        if isinstance(v, (list, tuple)):
            out.append(" ".join(map(str, v)))
        elif isinstance(v, dict):
            out.append(" ".join(str(x) for x in v.values()))
        elif v:
            out.append(str(v))
    return " ".join(out)


def build(out: Path, include_internal: bool):
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    db = sqlite3.connect(out)
    db.executescript(DDL)
    counts = Counter()
    facet_counts = defaultdict(Counter)

    def tag(rtype, rid, rec):
        for f in FACETS:
            for v in rec.get(f, []) or []:
                db.execute("INSERT INTO tags VALUES(?,?,?,?)", (rtype, rid, f, v))
                facet_counts[(rtype, f)][v] += 1

    for p in iter_records("product", private=include_internal):
        if p.get("internal") and not include_internal:
            counts["product_skipped_internal"] += 1
            continue
        if p.get("_private_priority") and not include_internal:
            p.pop("priority", None)
        db.execute("INSERT INTO products VALUES(?,?,?,?,?,?,?,?,?)",
                   (p["id"], p.get("name"), p.get("kind"), p.get("owner"), int(bool(p.get("internal"))),
                    p.get("status"), p.get("priority"), p.get("repo"), _j(p)))
        tag("product", p["id"], p)
        if p.get("parent"):
            db.execute("INSERT INTO links VALUES('product',?,'built_on','product',?)", (p["id"], p["parent"]))
        db.execute("INSERT INTO fts VALUES(?,?,?,?)", (p["id"], "product", p.get("name", ""),
                   _text(p, ["kind", "owner", "isolation", "role", "unique", "evidence", "identifiers"])))
        counts["product"] += 1

    for v in iter_records("vuln", private=include_internal):
        if v.get("internal") and not include_internal:
            counts["vuln_skipped_internal"] += 1
            continue
        ex = v.get("exploit") or {}
        db.execute("INSERT INTO vulns VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (v["id"], v.get("status"), v.get("date") or v.get("published"), v.get("title"), v.get("summary"),
                    int(bool(ex.get("kev"))), ex.get("epss"), ex.get("status"), int(bool(v.get("unverified"))), _j(v)))
        tag("vuln", v["id"], v)
        for a in v.get("aliases", []) or []:
            db.execute("INSERT INTO aliases VALUES(?,?)", (a, v["id"]))
        for pid in v.get("products", []) or []:
            db.execute("INSERT INTO links VALUES('vuln',?,'affects','product',?)", (v["id"], pid))
        for wid in v.get("related_works", []) or []:
            db.execute("INSERT INTO links VALUES('work',?,'discloses','vuln',?)", (wid, v["id"]))
        for o in v.get("variant_of", []) or []:
            db.execute("INSERT INTO links VALUES('vuln',?,'variant_of','vuln',?)", (v["id"], o))
        db.execute("INSERT INTO fts VALUES(?,?,?,?)", (v["id"], "vuln", v.get("title") or v["id"],
                   _text(v, ["summary", "aliases", "product_text", "root_cause_text", "boundary_text", "cwe", "references"])))
        counts["vuln"] += 1

    for w in iter_records("work", private=include_internal):
        if w.get("internal") and not include_internal:
            counts["work_skipped_internal"] += 1
            continue
        code = w.get("code") or {}
        db.execute("INSERT INTO works VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (w["id"], w.get("kind"), w.get("role"), w.get("title"), w.get("year"), w.get("venue"),
                    w.get("summary"), w.get("unique"), w.get("agent_pluggable"),
                    ",".join(code.get("repos", []) or []), ",".join(code.get("license", []) or []),
                    int(bool(w.get("internal"))), int(bool(w.get("unverified"))), _j(w)))
        tag("work", w["id"], w)
        for c in w.get("related_cves", []) or []:
            db.execute("INSERT INTO links VALUES('work',?,'discloses','vuln',?)", (w["id"], c))
        for pid in w.get("products", []) or []:
            db.execute("INSERT INTO links VALUES('work',?,?,'product',?)", (w["id"], w.get("role", "relates"), pid))
        db.execute("INSERT INTO fts VALUES(?,?,?,?)", (w["id"], "work", w.get("title", ""),
                   _text(w, ["summary", "unique", "interface_text", "venue", "code", "kind", "role"])))
        counts["work"] += 1

    if include_internal:
        for f in iter_records("finding", private=include_internal):
            db.execute("INSERT INTO findings VALUES(?,?,?,?,?)",
                       (f["id"], f.get("state"), f.get("target"), f.get("hypothesis"), _j(f)))
            tag("finding", f["id"], f)
            counts["finding"] += 1

    db.execute("DELETE FROM links WHERE rowid NOT IN (SELECT MIN(rowid) FROM links GROUP BY src_type,src_id,rel,dst_type,dst_id)")
    db.commit()
    write_summary(db, out.parent / "KB_SUMMARY.md", counts, include_internal)
    db.close()
    print(dict(counts), "->", out)


def write_summary(db, path, counts, include_internal):
    tax = taxonomy()
    L = ["# Sandbox vulnerability KB: summary", "",
         f"Build: {'private (includes internal records)' if include_internal else 'shareable (internal records excluded)'}", "",
         "| Records | Count |", "|---|---|"]
    for k in ("product", "vuln", "work", "finding"):
        L.append(f"| {k} | {counts.get(k, 0)} |")
    L += ["", "## Coverage by layer", "",
          "| Layer | Products | Vulns | Attack/defence works | Bug-finding tools |", "|---|---|---|---|---|"]
    for lay in tax["layer"]:
        def n(rtype, extra=""):
            return db.execute(f"SELECT COUNT(DISTINCT t.rid) FROM tags t {extra} WHERE t.rtype=? AND t.facet='layer' AND t.value=?",
                              (rtype, lay)).fetchone()[0]
        tools = db.execute("SELECT COUNT(DISTINCT t.rid) FROM tags t JOIN works w ON w.id=t.rid WHERE t.rtype='work' "
                           "AND t.facet='layer' AND t.value=? AND w.kind='tool'", (lay,)).fetchone()[0]
        L.append(f"| {lay} | {n('product')} | {n('vuln')} | {n('work') - tools} | {tools} |")
    L += ["", "## Vulnerabilities by violated assumption", "", "| Assumption | Vulns |", "|---|---|"]
    for a in tax["violated_assumption"]:
        c = db.execute("SELECT COUNT(*) FROM tags WHERE rtype='vuln' AND facet='violated_assumption' AND value=?", (a,)).fetchone()[0]
        L.append(f"| {a} | {c} |")
    path.write_text("\n".join(L) + "\n", encoding="utf-8")


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--private" in args:
        import os
        os.environ["SVKB_PRIVATE_DIR"] = args[args.index("--private") + 1]
    out = Path(args[args.index("--out") + 1]) if "--out" in args else INDEX_PATH
    build(out if out.is_absolute() else ROOT / out, "--include-internal" in args)
