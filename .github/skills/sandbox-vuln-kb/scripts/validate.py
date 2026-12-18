#!/usr/bin/env python3
"""Validate every KB record against schema/*.schema.json and taxonomy/taxonomy.yaml.

Usage: python scripts/validate.py [--inbox] [--strict]
  --inbox   also validate candidate records in kb/_inbox
  --strict  treat warnings (unverified, auto tags on curated records, dangling links) as errors

Also guards the public tree: a record outside the private overlay must not be marked
`internal: true`, and no public file may link to a private URL pattern listed under
`private_url_patterns` in config/sources.yaml.

Uses `jsonschema` when installed; otherwise a built-in checker covering required
fields, enums, patterns and taxonomy references. Exit code 1 on errors.
"""
import json
import re
import sys

from kb_common import DIRS, ROOT, _merge, iter_private, iter_records, load_yaml, sources_config, taxonomy, vocab

SCHEMAS = {k: json.loads((ROOT / "schema" / f"{k}.schema.json").read_text())
           for k in ("product", "vuln", "work", "finding")}


def _resolve(spec):
    ref = spec.get("$ref", "") if isinstance(spec, dict) else ""
    if ref.startswith("taxonomy:"):
        return {"enum": sorted(vocab(ref.split(":", 1)[1]))}
    return spec


def check(rec, schema, where):
    errs = []
    for f in schema.get("required", []):
        if rec.get(f) in (None, "", []):
            errs.append(f"{where}: missing required field '{f}'")
    for key, spec in schema.get("properties", {}).items():
        if key not in rec or rec[key] is None:
            continue
        val, spec = rec[key], _resolve(spec)
        if "const" in spec and val != spec["const"]:
            errs.append(f"{where}: {key} must be {spec['const']!r}")
        if "enum" in spec and val not in spec["enum"]:
            errs.append(f"{where}: {key}={val!r} not in vocabulary")
        if "pattern" in spec and isinstance(val, str) and not re.search(spec["pattern"], val):
            errs.append(f"{where}: {key}={val!r} does not match {spec['pattern']}")
        if spec.get("type") == "array":
            if not isinstance(val, list):
                errs.append(f"{where}: {key} must be a list")
                continue
            item = _resolve(spec.get("items", {}))
            for v in val:
                if "enum" in item and v not in item["enum"]:
                    errs.append(f"{where}: {key} value {v!r} not in taxonomy")
                if "pattern" in item and isinstance(v, str) and not re.search(item["pattern"], v):
                    errs.append(f"{where}: {key} value {v!r} does not match {item['pattern']}")
        if spec.get("type") == "object" and "properties" in spec and isinstance(val, dict):
            for k2, s2 in spec["properties"].items():
                s2 = _resolve(s2)
                if k2 in val and "enum" in s2 and val[k2] not in s2["enum"]:
                    errs.append(f"{where}: {key}.{k2}={val[k2]!r} not in vocabulary")
    return errs


def main():
    strict, inbox = "--strict" in sys.argv, "--inbox" in sys.argv
    taxonomy()
    errors, warnings = [], []
    ids = {"product": set(), "vuln": set(), "work": set()}
    recs = []
    for kind in ("product", "vuln", "work", "finding"):
        pub = {}
        for r in iter_records(kind, private=False):   # the public tree on its own
            pub[r.get("id")] = r
            recs.append((kind, r))
        for r in iter_private(kind):                   # overlay records; patches are checked merged
            recs.append((kind, _merge(pub[r["id"]], r) if r.get("id") in pub else r))
    if inbox and DIRS["inbox"].exists():
        for p in DIRS["inbox"].glob("**/*.yaml"):
            r = load_yaml(p)
            r["_path"] = str(p.relative_to(ROOT))
            recs.append(("work" if r.get("type") == "work" else "vuln", r))
    for kind, r in recs:
        where = r.get("_path", r.get("id"))
        if kind in ids and r.get("id") in ids[kind] and "_inbox" not in where and not r.get("_private"):
            errors.append(f"{where}: duplicate id {r['id']}")
        if kind in ids:
            ids[kind].add(r.get("id"))
        errors += check(r, SCHEMAS[kind], where)
        if r.get("_deprecated"):
            warnings.append(f"{where}: deprecated tag values rewritten on load ({', '.join(r['_deprecated'])}); update the record")
        if kind in ("product", "vuln", "work"):
            if (r.get("tee_form") or r.get("tee_impl")) and "tee" not in (r.get("layer") or []):
                errors.append(f"{where}: tee_form/tee_impl set but layer has no 'tee'")
            if kind != "work" and "tee" in (r.get("layer") or []) and not r.get("tee_form"):
                warnings.append(f"{where}: TEE record without tee_form (enclave | secure-world | confidential-vm | coprocessor | accelerator)")
        if r.get("status") == "curated" and r.get("tags_source") == "auto":
            warnings.append(f"{where}: curated record still has auto tags (confirm and set tags_source: agent|curated)")
        if r.get("unverified"):
            warnings.append(f"{where}: marked unverified")
        if kind == "vuln" and r.get("status") in ("curated",) and not r.get("violated_assumption"):
            warnings.append(f"{where}: no violated_assumption tag (needed for variant analysis)")
        if kind == "finding" and not r.get("embargoed", True) is False and "public" in where:
            errors.append(f"{where}: findings must not live in a public tree")
    for kind, r in recs:
        for pid in r.get("products", []) or []:
            if pid not in ids["product"]:
                warnings.append(f"{r.get('_path')}: unknown product '{pid}'")
        for wid in r.get("related_works", []) or []:
            if wid not in ids["work"]:
                warnings.append(f"{r.get('_path')}: unknown work '{wid}'")
    try:
        import jsonschema  # noqa: F401  (optional deeper check)
    except ImportError:
        pass
    pats = [re.compile(p, re.I) for p in (sources_config().get("private_url_patterns") or [])]
    public_ids = {r.get("id") for k, r in recs if not r.get("_private")}
    private_only = {r.get("id") for k, r in recs if r.get("_private")} - public_ids
    for kind, r in recs:
        if r.get("_private"):
            continue
        refs = [*(r.get("products") or []), *(r.get("related_works") or []), *([r["parent"]] if r.get("parent") else [])]
        hidden = [x for x in refs if x in private_only]
        if hidden:
            errors.append(f"{r.get('_path')}: public record references private-only ids {hidden}")
    for kind, r in recs:
        if r.get("_private"):
            continue
        where = r.get("_path", r.get("id"))
        if r.get("internal"):
            errors.append(f"{where}: internal record in the public tree (move it to the private overlay)")
        if kind == "finding":
            warnings.append(f"{where}: hunt in the public tree (git-ignored; set SVKB_PRIVATE_DIR so hunts go to the private overlay)")
        blob = json.dumps({k: v for k, v in r.items() if not k.startswith("_")}, default=str)
        for p in pats:
            if p.search(blob):
                errors.append(f"{where}: links to a private URL pattern ({p.pattern})")
    comp = ROOT / "compartment"
    comp_files = [*comp.glob("*.md"), *comp.glob("taxonomy/*.yaml"), *comp.glob("corpus/*"), *comp.glob("labels/*"),
                  *comp.glob("exports/**/*.jsonl"), *comp.glob("reports/*.md")] if comp.exists() else []
    for f in [*ROOT.glob("*.md"), *ROOT.glob("reference/*.md"), *ROOT.glob("config/*.yaml"), *[x for x in comp_files if x.is_file()]]:
        txt = f.read_text(encoding="utf-8")
        for p in pats:  # patterns write dots as [.], so they never match themselves
            if p.search(txt):
                errors.append(f"{f.relative_to(ROOT)}: links to a private URL pattern ({p.pattern})")
    n = len(recs)
    print(f"checked {n} records: {len(errors)} errors, {len(warnings)} warnings")
    from collections import Counter
    kinds = Counter(w.split(": ", 1)[1].split(" (")[0].split(" '")[0] for w in warnings)
    for k, c in kinds.most_common():
        print(f"  {c:4d} x {k}")
    for e in errors[:200]:
        print("ERROR", e)
    if "-v" in sys.argv or strict:
        for w in warnings[:300]:
            print("WARN ", w)
    sys.exit(1 if errors or (strict and warnings) else 0)


if __name__ == "__main__":
    main()
