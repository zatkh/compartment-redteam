#!/usr/bin/env python3
"""Query and curate the sandbox vulnerability KB. Designed to be called by an AI agent.

All read commands use build/kb.sqlite (run build_index.py first). Output is Markdown by
default; add --json for machine-readable output.

  kbq.py stats
  kbq.py search "virtio-fs symlink" [--type vuln|work|product] [--limit 20]
  kbq.py show <id>
  kbq.py list --type vuln [--layer L] [--interface I] [--assumption A] [--boundary B]
                          [--product P] [--root-cause R] [--status S] [--kind K] [--limit N]
  kbq.py variants <vuln-id> [--top 15] [--write]   # cross-product variant hunting
  kbq.py variants --interface virtio-fs --assumption timing
  kbq.py surface <product-id>                      # interfaces + known bugs + tools for one target
  kbq.py gaps                                      # under-studied layers/interfaces/products
  kbq.py tools [--interface I] [--layer L] [--pluggable]
  kbq.py inbox [--source S]                        # candidates awaiting triage
  kbq.py promote <inbox-file> --layer L --interface I --assumption A --boundary B
                 [--root-cause R] [--products p1,p2] [--confidence 0.8] [--note "..."]
  kbq.py reject <inbox-file> --reason "..."
  kbq.py vocab [facet]                             # list allowed tag values
"""
import argparse
import datetime as dt
import json
import os
import shutil
import sqlite3
import sys
from pathlib import Path

from kb_common import (DIRS, INDEX_PATH, ROOT, dump_yaml, load_yaml, record_path, slugify,
                       taxonomy, today, vocab, private_dir)

FACET_ARG = {"layer": "layer", "interface": "interface", "assumption": "violated_assumption",
             "boundary": "boundary", "root_cause": "root_cause"}
TABLE = {"vuln": "vulns", "work": "works", "product": "products", "finding": "findings"}
# Optional ranking bonus for products you own (comma-separated owners, e.g. SVKB_FOCUS_OWNERS="Acme").
FOCUS_OWNERS = {o.strip() for o in os.environ.get("SVKB_FOCUS_OWNERS", "").split(",") if o.strip()}


def db():
    if not INDEX_PATH.exists():
        sys.exit("index missing: run `python scripts/build_index.py` first")
    c = sqlite3.connect(INDEX_PATH)
    c.row_factory = sqlite3.Row
    return c


def rec(c, rtype, rid):
    r = c.execute(f"SELECT json FROM {TABLE[rtype]} WHERE id=?", (rid,)).fetchone()
    return json.loads(r["json"]) if r else None


def find_any(c, rid):
    for t in ("vuln", "work", "product", "finding"):
        r = rec(c, t, rid)
        if r:
            return t, r
    a = c.execute("SELECT rid FROM aliases WHERE alias=?", (rid,)).fetchone()
    if a:
        return "vuln", rec(c, "vuln", a["rid"])
    return None, None


def tags_of(c, rtype, rid, facet):
    return [r["value"] for r in c.execute("SELECT value FROM tags WHERE rtype=? AND rid=? AND facet=?", (rtype, rid, facet))]


def out(obj, as_json, md):
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str) if as_json else md)


# ------------------------------------------------------------------ commands
def cmd_stats(a):
    c = db()
    s = {t: c.execute(f"SELECT COUNT(*) FROM {TABLE[t]}").fetchone()[0] for t in TABLE}
    s["vuln_by_status"] = dict(c.execute("SELECT status, COUNT(*) FROM vulns GROUP BY status").fetchall())
    s["work_by_kind"] = dict(c.execute("SELECT kind, COUNT(*) FROM works GROUP BY kind").fetchall())
    s["kev"] = c.execute("SELECT COUNT(*) FROM vulns WHERE kev=1").fetchone()[0]
    md = "\n".join(f"- **{k}**: {v}" for k, v in s.items())
    out(s, a.json, md)


def cmd_search(a):
    c = db()
    q = " OR ".join(f'"{w}"' for w in a.query.replace('"', " ").split()) if not a.exact else f'"{a.query}"'
    sql = "SELECT rid, rtype, title, snippet(fts, 3, '[', ']', '…', 12) AS snip, bm25(fts) AS score FROM fts WHERE fts MATCH ?"
    params = [q]
    if a.type:
        sql += " AND rtype=?"
        params.append(a.type)
    sql += " ORDER BY score LIMIT ?"
    params.append(a.limit)
    rows = [dict(r) for r in c.execute(sql, params)]
    md = "\n".join(f"- `{r['rtype']}` **{r['rid']}** — {r['title']}: {r['snip']}" for r in rows) or "no matches"
    out(rows, a.json, md)


def cmd_show(a):
    c = db()
    t, r = find_any(c, a.id)
    if not r:
        sys.exit(f"not found: {a.id}")
    links = [dict(x) for x in c.execute("SELECT * FROM links WHERE (src_type=? AND src_id=?) OR (dst_type=? AND dst_id=?)",
                                        (t, r["id"], t, r["id"]))]
    r["_links"] = links
    if a.json:
        out(r, True, "")
    else:
        import yaml
        print(yaml.safe_dump(r, sort_keys=False, allow_unicode=True, width=100))


def _filter_sql(a, rtype):
    sql = f"SELECT x.id FROM {TABLE[rtype]} x WHERE 1=1"
    params = []
    for arg, facet in FACET_ARG.items():
        v = getattr(a, arg, None)
        if v:
            sql += f" AND x.id IN (SELECT rid FROM tags WHERE rtype=? AND facet=? AND value=?)"
            params += [rtype, facet, v]
    if getattr(a, "product", None):
        sql += " AND x.id IN (SELECT src_id FROM links WHERE dst_type='product' AND dst_id=?)"
        params.append(a.product)
    if getattr(a, "status", None):
        sql += " AND x.status=?" if rtype != "finding" else " AND x.state=?"
        params.append(a.status)
    if getattr(a, "kind", None) and rtype in ("work", "product"):
        sql += " AND x.kind=?"
        params.append(a.kind)
    return sql, params


def cmd_list(a):
    c = db()
    sql, params = _filter_sql(a, a.type)
    sql += " LIMIT ?"
    params.append(a.limit)
    ids = [r[0] for r in c.execute(sql, params)]
    rows = [rec(c, a.type, i) for i in ids]
    lines = []
    for r in rows:
        title = r.get("title") or r.get("name") or r.get("hypothesis", "")
        extra = ", ".join(r.get("interface", []) or r.get("attack_surface", []) or [])
        lines.append(f"- **{r['id']}** — {title} ({extra})")
    out(rows, a.json, "\n".join(lines) or "no matches")


def _product_rows(c):
    out_ = {}
    for r in c.execute("SELECT id, json FROM products"):
        out_[r["id"]] = json.loads(r["json"])
    return out_


def _tools_for(c, interfaces, layers, limit=6):
    res = []
    q = ("SELECT w.id, w.title, w.agent_pluggable, w.repos, w.license, "
         " SUM(CASE WHEN t.facet='interface' THEN 3 ELSE 1 END) AS score FROM works w JOIN tags t ON t.rid=w.id AND t.rtype='work' "
         "WHERE w.kind='tool' AND ((t.facet='interface' AND t.value IN ({})) OR (t.facet='layer' AND t.value IN ({}))) "
         "GROUP BY w.id ORDER BY (w.agent_pluggable='yes') DESC, score DESC LIMIT ?")
    i_ph = ",".join("?" * len(interfaces)) or "''"
    l_ph = ",".join("?" * len(layers)) or "''"
    for r in c.execute(q.format(i_ph, l_ph), [*interfaces, *layers, limit]):
        res.append(dict(r))
    return res


def cmd_variants(a):
    """Given a seed vuln (or interface+assumption), find other products exposing the same
    interface, the sibling bugs already known, and tools to hunt with."""
    c = db()
    prods = _product_rows(c)
    if a.id:
        t, seed = find_any(c, a.id)
        if t != "vuln":
            sys.exit(f"not a vuln: {a.id}")
        ifaces = seed.get("interface", []) or []
        assumptions = seed.get("violated_assumption", []) or []
        layers = seed.get("layer", []) or []
        affected = set(seed.get("products", []) or [])
        seed_id = seed["id"]
    else:
        ifaces = [a.interface] if a.interface else []
        assumptions = [a.assumption] if a.assumption else []
        layers = [a.layer] if a.layer else []
        affected, seed_id = set(), None
    if not ifaces and not layers:
        sys.exit("seed has no interface/layer tags: tag it first (kbq.py promote / edit YAML)")
    # siblings: other vulns sharing an interface (and assumption, if known)
    sib_sql = ("SELECT DISTINCT v.id, v.title, v.summary FROM vulns v JOIN tags t ON t.rid=v.id AND t.rtype='vuln' "
               "WHERE t.facet='interface' AND t.value IN ({}) AND v.id != ?").format(",".join("?" * len(ifaces)) or "''")
    siblings = [dict(r) for r in c.execute(sib_sql, [*ifaces, seed_id or ""])]
    if assumptions:
        keep = {r["rid"] for r in c.execute(
            "SELECT rid FROM tags WHERE rtype='vuln' AND facet='violated_assumption' AND value IN ({})".format(",".join("?" * len(assumptions))),
            assumptions)}
        siblings = [s for s in siblings if s["id"] in keep] or siblings
    # targets: products whose attack surface or known bugs include the interface
    targets = []
    for pid, p in prods.items():
        if pid in affected:
            continue
        surf = set(p.get("attack_surface", []) or [])
        shared = [i for i in ifaces if i in surf]
        lay = [l for l in layers if l in (p.get("layer") or [])]
        if not shared and not (lay and not ifaces):
            continue
        known = c.execute("SELECT COUNT(DISTINCT l.src_id) FROM links l JOIN tags t ON t.rid=l.src_id AND t.rtype='vuln' "
                          "WHERE l.dst_id=? AND l.rel='affects' AND t.facet='interface' AND t.value IN ({})".format(
                              ",".join("?" * len(ifaces)) or "''"), [pid, *ifaces]).fetchone()[0]
        prio = p.get("priority") or 9
        score = len(shared) * 3 + len(lay) + (6 - min(prio, 6)) * 2 + (2 if p.get("owner") in FOCUS_OWNERS else 0) - known
        targets.append({"product": pid, "name": p.get("name"), "priority": p.get("priority"), "shared_interfaces": shared,
                        "known_bugs_same_interface": known, "internal": p.get("internal", False), "score": score})
    targets.sort(key=lambda x: -x["score"])
    targets = targets[: a.top]
    tools = _tools_for(c, ifaces, layers)
    hyps = []
    for tg in targets:
        hyps.append({
            "target": tg["product"],
            "hypothesis": (f"{tg['name']} exposes {', '.join(tg['shared_interfaces']) or ', '.join(layers)} to the less-trusted side; "
                           f"check whether its trusted consumer makes the same {'/'.join(assumptions) or 'trust'} assumption"
                           + (f" as {seed_id}" if seed_id else "") + "."),
            "suggested_tools": [t["id"] for t in tools[:3]],
        })
    result = {"seed": seed_id, "interfaces": ifaces, "assumptions": assumptions, "layers": layers,
              "siblings": siblings[:15], "targets": targets, "tools": tools, "hunts": hyps}
    if a.write:
        written = write_hunts(result)
        result["written"] = written
    md = [f"## Variant hunt for {seed_id or ', '.join(ifaces + assumptions)}",
          f"Interfaces: {', '.join(ifaces) or '-'} · Assumptions: {', '.join(assumptions) or '-'} · Layers: {', '.join(layers) or '-'}", "",
          "### Known siblings", *([f"- **{s['id']}** {s['title'] or ''} — {(s['summary'] or '')[:140]}" for s in siblings[:10]] or ["- none"]), "",
          "### Targets to check (ranked)", "| Product | Priority | Shared interfaces | Known same-interface bugs |", "|---|---|---|---|",
          *[f"| {t['product']}{' (private)' if t['internal'] else ''} | {t['priority'] or '-'} | {', '.join(t['shared_interfaces']) or '-'} | {t['known_bugs_same_interface']} |" for t in targets], "",
          "### Tools", *([f"- **{t['id']}** ({t['agent_pluggable']}, {t['license'] or 'licence ?'}) {t['repos']}" for t in tools] or ["- none tagged"])]
    if a.write:
        md += ["", f"Wrote {len(result['written'])} embargoed hunt records ({'private overlay' if private_dir() else 'kb/findings/, git-ignored'})."]
    out(result, a.json, "\n".join(md))


def write_hunts(result):
    written = []
    d = dt.date.today().strftime("%Y%m%d")
    for h in result["hunts"]:
        hid = f"HUNT-{d}-{slugify(h['target'])[:30]}-{slugify(result['seed'] or '-'.join(result['interfaces']))[:20]}"
        p = record_path("finding", hid)
        if p.exists():
            continue
        dump_yaml({"id": hid, "type": "finding", "state": "hypothesis", "target": h["target"], "hypothesis": h["hypothesis"],
                   "inspired_by": [x for x in [result["seed"]] if x], "interface": result["interfaces"],
                   "violated_assumption": result["assumptions"], "layer": result["layers"],
                   "tools": h["suggested_tools"], "embargoed": True, "created": today(), "updated": today()}, p)
        try:
            written.append(str(p.relative_to(ROOT)))
        except ValueError:
            written.append(str(p))
    return written


def cmd_surface(a):
    c = db()
    p = rec(c, "product", a.id)
    if not p:
        sys.exit(f"unknown product {a.id}")
    surf = p.get("attack_surface", []) or []
    vulns = [dict(r) for r in c.execute("SELECT v.id, v.title, v.summary FROM vulns v JOIN links l ON l.src_id=v.id "
                                        "WHERE l.rel='affects' AND l.dst_id=?", (a.id,))]
    peers = []
    for i in surf:
        n = c.execute("SELECT COUNT(DISTINCT rid) FROM tags WHERE rtype='vuln' AND facet='interface' AND value=?", (i,)).fetchone()[0]
        peers.append({"interface": i, "known_vulns_anywhere": n})
    tools = _tools_for(c, surf, p.get("layer", []) or [], limit=8)
    res = {"product": p, "interfaces": peers, "own_vulns": vulns, "tools": tools}
    md = [f"## Attack surface: {p.get('name')} ({a.id})", f"Primitive: {', '.join(p.get('primitive', []) or ['-'])} · Layer: {', '.join(p.get('layer', []) or ['-'])} · Priority: {p.get('priority') or '-'}", "",
          "| Interface to enumerate | Known vulns on this interface (any product) |", "|---|---|",
          *[f"| {x['interface']} | {x['known_vulns_anywhere']} |" for x in peers], "",
          "### Known vulns on this product", *([f"- **{v['id']}** {v['title'] or ''}" for v in vulns] or ["- none recorded"]), "",
          "### Tools", *([f"- **{t['id']}** ({t['agent_pluggable']}) {t['repos']}" for t in tools] or ["- none"])]
    out(res, a.json, "\n".join(md))


def cmd_gaps(a):
    c = db()
    tax = taxonomy()
    rows = []
    for i, spec in tax["interface"].items():
        n_prod = c.execute("SELECT COUNT(DISTINCT rid) FROM tags WHERE rtype='product' AND facet='attack_surface' AND value=?", (i,)).fetchone()[0]
        n_v = c.execute("SELECT COUNT(DISTINCT rid) FROM tags WHERE rtype='vuln' AND facet='interface' AND value=?", (i,)).fetchone()[0]
        n_w = c.execute("SELECT COUNT(DISTINCT t.rid) FROM tags t JOIN works w ON w.id=t.rid WHERE t.rtype='work' AND t.facet='interface' AND t.value=? AND w.kind!='tool'", (i,)).fetchone()[0]
        n_t = c.execute("SELECT COUNT(DISTINCT t.rid) FROM tags t JOIN works w ON w.id=t.rid WHERE t.rtype='work' AND t.facet='interface' AND t.value=? AND w.kind='tool'", (i,)).fetchone()[0]
        flag = []
        if n_prod and not n_t:
            flag.append("no tool")
        if n_prod >= 3 and n_v == 0:
            flag.append("exposed but no known bugs")
        if n_v and not n_w:
            flag.append("bugs but no research")
        rows.append({"interface": i, "layer": spec.get("layer"), "products_exposing": n_prod, "vulns": n_v,
                     "works": n_w, "tools": n_t, "flags": flag})
    rows.sort(key=lambda r: (-len(r["flags"]), -r["products_exposing"]))
    hp = [dict(r) for r in c.execute(
        "SELECT p.id, p.name, p.priority FROM products p WHERE p.priority IS NOT NULL AND p.id NOT IN "
        "(SELECT dst_id FROM links WHERE rel='affects') ORDER BY p.priority LIMIT 25")]
    res = {"interfaces": rows, "priority_products_without_vulns": hp}
    md = ["## Coverage gaps", "", "| Interface | Layer | Products exposing | Vulns | Research | Tools | Flags |", "|---|---|---|---|---|---|---|",
          *[f"| {r['interface']} | {r['layer']} | {r['products_exposing']} | {r['vulns']} | {r['works']} | {r['tools']} | {'; '.join(r['flags'])} |" for r in rows], "",
          "### Priority products with no recorded vulnerabilities", *[f"- P{r['priority']} **{r['id']}** {r['name']}" for r in hp]]
    out(res, a.json, "\n".join(md))


def cmd_tools(a):
    c = db()
    sql = "SELECT id, title, agent_pluggable, repos, license, summary FROM works WHERE kind='tool'"
    params = []
    if a.interface:
        sql += " AND id IN (SELECT rid FROM tags WHERE rtype='work' AND facet='interface' AND value=?)"
        params.append(a.interface)
    if a.layer:
        sql += " AND id IN (SELECT rid FROM tags WHERE rtype='work' AND facet='layer' AND value=?)"
        params.append(a.layer)
    if a.pluggable:
        sql += " AND agent_pluggable='yes'"
    rows = [dict(r) for r in c.execute(sql + " ORDER BY agent_pluggable='yes' DESC, title", params)]
    out(rows, a.json, "\n".join(f"- **{r['id']}** [{r['agent_pluggable']}] {r['license'] or 'licence ?'} {r['repos']} — {(r['summary'] or '')[:120]}" for r in rows) or "none")


# ------------------------------------------------------------------ curation
def _inbox_files(source=None):
    base = DIRS["inbox"] / source if source else DIRS["inbox"]
    return sorted(base.glob("**/*.yaml")) if base.exists() else []


def cmd_inbox(a):
    items = []
    for p in _inbox_files(a.source):
        r = load_yaml(p)
        items.append({"file": str(p.relative_to(ROOT)), "id": r.get("id"), "products": r.get("products"),
                      "summary": (r.get("summary") or "")[:200], "suggested_tags": r.get("suggested_tags")})
    md = "\n".join(f"- `{i['file']}` **{i['id']}** {i['products']} — {i['summary']}\n  suggested: {i['suggested_tags']}" for i in items)
    out(items, a.json, md or "inbox empty")


def _check_vals(facet, vals):
    allowed = vocab(facet)
    bad = [v for v in vals if v not in allowed]
    if bad:
        sys.exit(f"invalid {facet}: {bad}. Allowed: {sorted(allowed)}")
    return vals


def cmd_promote(a):
    p = Path(a.file)
    p = p if p.is_absolute() else ROOT / p
    r = load_yaml(p)
    split = lambda s: [x.strip() for x in s.split(",") if x.strip()] if s else []
    if r.get("type") == "work":
        return _promote_work(a, p, r, split)
    r["layer"] = _check_vals("layer", split(a.layer))
    r["interface"] = _check_vals("interface", split(a.interface))
    r["violated_assumption"] = _check_vals("violated_assumption", split(a.assumption))
    r["boundary"] = _check_vals("boundary", split(a.boundary))
    if a.root_cause:
        r["root_cause"] = _check_vals("root_cause", split(a.root_cause))
    if a.products:
        r["products"] = split(a.products)
    if not (r["layer"] and r["interface"] and r["violated_assumption"] and r["boundary"]):
        sys.exit("promote needs --layer, --interface, --assumption and --boundary")
    r.update({"status": "curated", "tags_source": "agent", "tag_confidence": a.confidence, "updated": today()})
    if a.note:
        r["triage_note"] = a.note
    r.pop("suggested_tags", None)
    dest = record_path("vuln", r["id"])
    if dest.exists():
        old = load_yaml(dest)
        for k in ("variant_of", "related_works", "sources"):
            r[k] = sorted(set(old.get(k, []) or []) | set(r.get(k, []) or []))
    dump_yaml(r, dest)
    p.unlink()
    print(f"promoted -> {dest.relative_to(ROOT)} (rebuild the index to query it)")


def _promote_work(a, p, r, split):
    r["layer"] = _check_vals("layer", split(a.layer))
    r["interface"] = _check_vals("interface", split(a.interface))
    if a.kind:
        r["kind"] = _check_vals("work_kind", [a.kind])[0]
    if a.role:
        r["role"] = _check_vals("work_role", [a.role])[0]
    if a.products:
        r["products"] = split(a.products)
    if not r["layer"]:
        sys.exit("promoting a work needs at least --layer (and ideally --interface, --kind, --role)")
    r.update({"status": "curated", "tags_source": "agent", "updated": today()})
    if a.note:
        r["unique"] = a.note
    r.pop("suggested_tags", None)
    dest = record_path("work", r["id"])
    dump_yaml(r, dest)
    p.unlink()
    print(f"promoted work -> {dest.relative_to(ROOT)}")


def cmd_reject(a):
    p = Path(a.file)
    p = p if p.is_absolute() else ROOT / p
    r = load_yaml(p)
    log = ROOT / ".state" / "rejected.jsonl"
    log.parent.mkdir(exist_ok=True)
    with open(log, "a") as fh:
        fh.write(json.dumps({"id": r.get("id"), "reason": a.reason, "date": today()}) + "\n")
    p.unlink()
    print(f"rejected {r.get('id')}")


def cmd_vocab(a):
    tax = taxonomy()
    facets = [a.facet] if a.facet else [k for k in tax if k != "version"]
    res = {f: (list(tax[f].keys()) if isinstance(tax[f], dict) else tax[f]) for f in facets}
    out(res, a.json, "\n".join(f"- **{k}**: {', '.join(v)}" for k, v in res.items()))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("stats")
    s = sp.add_parser("search"); s.add_argument("query"); s.add_argument("--type"); s.add_argument("--limit", type=int, default=20); s.add_argument("--exact", action="store_true")
    s = sp.add_parser("show"); s.add_argument("id")
    s = sp.add_parser("list"); s.add_argument("--type", default="vuln", choices=list(TABLE))
    for k in ("layer", "interface", "assumption", "boundary", "product", "status", "kind"):
        s.add_argument(f"--{k}")
    s.add_argument("--root-cause", dest="root_cause"); s.add_argument("--limit", type=int, default=50)
    s = sp.add_parser("variants"); s.add_argument("id", nargs="?"); s.add_argument("--interface"); s.add_argument("--assumption")
    s.add_argument("--layer"); s.add_argument("--top", type=int, default=15); s.add_argument("--write", action="store_true")
    s = sp.add_parser("surface"); s.add_argument("id")
    sp.add_parser("gaps")
    s = sp.add_parser("tools"); s.add_argument("--interface"); s.add_argument("--layer"); s.add_argument("--pluggable", action="store_true")
    s = sp.add_parser("inbox"); s.add_argument("--source")
    s = sp.add_parser("promote"); s.add_argument("file")
    for k in ("layer", "interface", "assumption", "boundary", "products", "note", "kind", "role"):
        s.add_argument(f"--{k}")
    s.add_argument("--root-cause", dest="root_cause"); s.add_argument("--confidence", type=float, default=0.7)
    s = sp.add_parser("reject"); s.add_argument("file"); s.add_argument("--reason", required=True)
    s = sp.add_parser("vocab"); s.add_argument("facet", nargs="?")
    a = ap.parse_args()
    for sub in sp.choices.values():  # allow --json after the subcommand too
        pass
    globals()[f"cmd_{a.cmd}"](a)


if __name__ == "__main__":
    if "--json" in sys.argv[2:]:
        sys.argv.remove("--json")
        sys.argv.insert(1, "--json")
    main()
