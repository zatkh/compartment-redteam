#!/usr/bin/env python3
"""Minimal MCP (Model Context Protocol) stdio server exposing the KB to any MCP client.

Register it in your agent/IDE MCP config, e.g.
  {"servers": {"sandbox-vuln-kb": {"type": "stdio", "command": "python",
                                   "args": ["<path>/scripts/mcp_server.py"]}}}
Read tools are always on. Write tools (kb_promote, kb_reject, kb_variants with write=true)
need SVKB_ALLOW_WRITE=1 in the server environment.
"""
import json
import math
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(os.environ.get("SVKB_ROOT", Path(__file__).resolve().parent.parent))
KBQ = [sys.executable, str(ROOT / "scripts" / "kbq.py"), "--json"]
CKB = [sys.executable, str(ROOT / "compartment" / "scripts" / "ckb.py")]
WRITE = os.environ.get("SVKB_ALLOW_WRITE") == "1"

S = lambda **p: {"type": "object", "properties": p, "additionalProperties": False}
STR = {"type": "string"}
INT = {"type": "integer", "minimum": 1, "maximum": 1000}
INT0 = {"type": "integer", "minimum": 0, "maximum": 1000}
BOOL = {"type": "boolean"}

TOOLS = {
    "kb_search": ("Full-text search over vulnerabilities, papers/tools and products.",
                  S(query=STR, type={"type": "string", "enum": ["vuln", "work", "product"]}, limit=INT), ["query"]),
    "kb_show": ("Show one record (CVE/GHSA/INC id, work id or product id) with its links.", S(id=STR), ["id"]),
    "kb_list": ("List records filtered by taxonomy tags. Use kb_vocab for allowed values.",
                S(type={"type": "string", "enum": ["vuln", "work", "product", "finding"]}, layer=STR, interface=STR,
                  assumption=STR, boundary=STR, product=STR, root_cause=STR, status=STR, kind=STR, limit=INT), []),
    "kb_variants": ("Variant analysis: from a seed vuln id (or interface+assumption) find other products exposing the same "
                    "interface, known sibling bugs and tools to hunt with. write=true records hunt hypotheses.",
                    S(id=STR, interface=STR, assumption=STR, layer=STR, top=INT, write=BOOL), []),
    "kb_surface": ("Attack surface of one product: interfaces to enumerate, its known bugs, suitable tools.", S(id=STR), ["id"]),
    "kb_gaps": ("Coverage gaps: exposed interfaces with no known bugs, no tools or no research.", S(), []),
    "kb_tools": ("Bug-finding tools in the KB, filtered by interface/layer; pluggable=true for agent-drivable ones.",
                 S(interface=STR, layer=STR, pluggable=BOOL), []),
    "kb_inbox": ("Candidates from the feeds awaiting triage, with suggested tags.", S(source=STR), []),
    "kb_vocab": ("Allowed taxonomy values (layer, interface, violated_assumption, boundary, root_cause, ...).", S(facet=STR), []),
    "kb_promote": ("[write] Accept an inbox candidate with confirmed tags (comma-separated values).",
                   S(file=STR, layer=STR, interface=STR, assumption=STR, boundary=STR, root_cause=STR, products=STR,
                     kind=STR, role=STR, confidence={"type": "number", "minimum": 0, "maximum": 1}, note=STR), ["file", "layer"]),
    "kb_reject": ("[write] Reject an inbox candidate with a reason.", S(file=STR, reason=STR), ["file", "reason"]),
    "compartment_search": ("Search the compartment knowledge base (class definitions, archetypes, CBSS rules, labelled public "
                           "advisories, papers, products). type: class|archetype|rule|record|work|product|category|tee_impl; arc: C|S|I (TEE is one category; form and implementation are facets).",
                           S(query=STR, type=STR, arc=STR, family=STR, cls=STR, k=INT), ["query"]),
    "compartment_classify": ("Silver pre-label of an advisory or finding with the compartment model (archetype, class, outcome, "
                             "fan-out, direction, CBSS vector). family: e.g. vm-microvm-vmm, process-container-runtime, tee-cvm, "
                             "tee-secure-world, tee-enclave, language-wasm-runtime (old names are accepted as aliases). Review the result; it is not ground truth.",
                             S(family=STR, title=STR, impact=STR, description=STR), ["family", "title"]),
    "compartment_score": ("CBSS v0.2 vector, level and tier from explicit fields (arc, cls, ch, ol, f, dir, cd, cx, ap, tm, br, ps, dt; for TEEs also cat, form, rch).",
                          S(cat=STR, form=STR, rch=STR, arc=STR, cls=STR, ch=STR, ol=STR, f=INT, dir=STR, cd=INT0, cx=INT0, ap=STR, tm=STR, br=STR, ps=STR, dt=STR),
                          ["arc", "cls", "ch", "ol", "f", "dir"]),
    "compartment_show": ("Show one labelled corpus record (XSA, GHSA, CVE or INC id) with its labels, signals and source.", S(id=STR), ["id"]),
}


def validate_arguments(name, args):
    if not isinstance(args, dict):
        raise ValueError("arguments must be an object")
    _, schema, required = TOOLS[name]
    properties = schema["properties"]
    if set(args) - set(properties):
        raise ValueError("undeclared tool argument")
    if any(key not in args for key in required):
        raise ValueError("missing required tool argument")
    types = {"string": (str,), "integer": (int,), "number": (int, float), "boolean": (bool,)}
    for key, value in args.items():
        spec = properties[key]
        if type(value) not in types[spec["type"]]:
            raise ValueError(f"invalid type for {key}")
        if isinstance(value, str) and (not value or "\0" in value):
            raise ValueError(f"invalid value for {key}")
        if "enum" in spec and value not in spec["enum"]:
            raise ValueError(f"invalid choice for {key}")
        if spec["type"] in ("integer", "number"):
            if not math.isfinite(value) or value < spec["minimum"] or value > spec["maximum"]:
                raise ValueError(f"out of range: {key}")


def flag_argv(cmd, a, pos):
    """Values are bound as --flag=value and positionals follow '--', so no value can become an option."""
    argv = [cmd]
    positional = a.pop(pos[cmd], None) if cmd in pos else None
    for k, v in a.items():
        if v is None or v == "" or v is False:
            continue
        flag = "--" + k.replace("_", "-")
        argv += [flag] if v is True else [f"{flag}={v}"]
    if positional is not None:
        argv += ["--", str(positional)]
    return argv


def to_argv(name, a):
    pos = {"search": "query", "show": "id", "surface": "id", "variants": "id", "promote": "file", "reject": "file", "vocab": "facet"}
    return flag_argv(name[3:], a, pos)


def compartment_argv(name, a):
    sub = name.split("_", 1)[1]
    if sub == "search":
        a["json"] = True
    return flag_argv(sub, a, {"search": "query", "show": "id"})


def call(name, args):
    if name not in TOOLS:
        raise ValueError(f"unknown tool {name}")
    validate_arguments(name, args)
    if name.startswith("compartment_"):
        r = subprocess.run(CKB + compartment_argv(name, dict(args)), cwd=ROOT, text=True, capture_output=True, timeout=120)
        return (r.stdout or r.stderr)[-60000:], r.returncode != 0
    writes = name in ("kb_promote", "kb_reject") or (name == "kb_variants" and args.get("write"))
    if writes and not WRITE:
        return "write tools are disabled: start the server with SVKB_ALLOW_WRITE=1", True
    r = subprocess.run(KBQ + to_argv(name, dict(args)), cwd=ROOT, text=True, capture_output=True, timeout=120)
    return (r.stdout or r.stderr)[-60000:], r.returncode != 0


def handle(msg):
    mid, method = msg.get("id"), msg.get("method")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "sandbox-vuln-kb", "version": "1.0.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": n, "description": d, "inputSchema": {**sch, "required": req}} for n, (d, sch, req) in TOOLS.items()]}}
    if method == "tools/call":
        p = msg.get("params", {})
        try:
            text, err = call(p.get("name"), p.get("arguments") or {})
        except Exception as e:  # report tool errors in-band
            text, err = str(e), True
        return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text}], "isError": err}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if mid is None:  # notification
        return None
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            resp = handle(json.loads(line))
        except Exception as e:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(e)}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
