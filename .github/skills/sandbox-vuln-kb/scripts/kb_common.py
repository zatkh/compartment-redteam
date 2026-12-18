"""Shared helpers for the sandbox vulnerability knowledge base (stdlib + PyYAML only)."""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required: pip install pyyaml")

ROOT = Path(os.environ.get("SVKB_ROOT", Path(__file__).resolve().parent.parent))
KB = ROOT / "kb"
DIRS = {"product": KB / "products", "vuln": KB / "vulns", "work": KB / "works",
        "finding": KB / "findings", "inbox": KB / "_inbox"}
STATE = ROOT / ".state"
TAXONOMY_PATH = ROOT / "taxonomy" / "taxonomy.yaml"
SOURCES_PATH = ROOT / "config" / "sources.yaml"
INDEX_PATH = ROOT / "build" / "kb.sqlite"

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
GHSA_RE = re.compile(r"\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b")
GH_REPO_RE = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")


# ---------------------------------------------------------------- yaml i/o
class _Dumper(yaml.SafeDumper):
    pass


def _str_rep(dumper, data):
    style = "|" if "\n" in data else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


_Dumper.add_representer(str, _str_rep)


def load_yaml(path: Path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def dump_yaml(obj, path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        yaml.dump(obj, fh, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=100)


def private_dir() -> Path | None:
    """Optional private overlay (env SVKB_PRIVATE_DIR): a separate, access-controlled folder with the
    same kb/ layout plus priorities.yaml. A record whose id also exists publicly is a patch: its
    fields override the public ones (nested dicts merge). Overlay records are always treated as
    internal; hunts are written there. Nothing in it ships with this package."""
    v = os.environ.get("SVKB_PRIVATE_DIR")
    return Path(v).expanduser().resolve() if v else None


def _iter_dir(d: Path, base: Path):
    if not d.exists():
        return
    for p in sorted(d.glob("**/*.yaml")):
        rec = load_yaml(p)
        if isinstance(rec, dict):
            normalize_tags(rec)
            try:
                rec["_path"] = str(p.relative_to(base))
            except ValueError:
                rec["_path"] = str(p)
            yield rec


def iter_private(kind: str):
    """Records of one kind from the private overlay only (always internal)."""
    priv = private_dir()
    if not priv:
        return
    for rec in _iter_dir(priv / DIRS[kind].relative_to(ROOT), priv):
        rec["internal"] = True
        rec["_private"] = True
        rec["_path"] = "private:" + rec["_path"]
        yield rec


def _merge(base: dict, patch: dict) -> dict:
    out = dict(base)
    for k, v in patch.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def iter_records(kind: str, private: bool | None = None):
    """Public records merged with the private overlay. private=False ignores the overlay
    (shareable builds); None/True use it when SVKB_PRIVATE_DIR is set."""
    priv = private_dir() if private is not False else None
    private = {r.get("id"): r for r in iter_private(kind)} if priv else {}
    prios = {}
    if priv and kind == "product" and (priv / "priorities.yaml").exists():
        prios = load_yaml(priv / "priorities.yaml") or {}
    for rec in _iter_dir(DIRS[kind], ROOT):
        if rec.get("id") in private:   # overlay record = patch over the public one (dicts merge, rest replaced)
            patch = private.pop(rec["id"])
            rec = _merge(rec, patch)
            rec.update(internal=True, _private=True, _path=patch["_path"])
        if rec.get("id") in prios:
            rec["priority"] = prios[rec["id"]]
            rec["_private_priority"] = True
        yield rec
    for rec in private.values():
        if rec.get("id") in prios:
            rec["priority"] = prios[rec["id"]]
        yield rec


def record_path(kind: str, rid: str) -> Path:
    priv = private_dir()
    if kind == "finding" and priv:
        return priv / "kb" / "findings" / f"{safe_filename(rid)}.yaml"
    return DIRS[kind] / f"{safe_filename(rid)}.yaml"


def safe_filename(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", s).strip("_")[:120]


def slugify(s: str) -> str:
    s = re.sub(r"[*_`]", "", s)
    s = re.sub(r"\(.*?\)", "", s)
    s = re.sub(r"[^A-Za-z0-9]+", "-", s.lower()).strip("-")
    return s[:60] or "item"


def today() -> str:
    return _dt.date.today().isoformat()


# ---------------------------------------------------------------- taxonomy
_TAX = None


def taxonomy() -> dict:
    global _TAX
    if _TAX is None:
        _TAX = load_yaml(TAXONOMY_PATH)
    return _TAX


def normalize_tags(rec: dict) -> dict:
    """Rewrite deprecated v1 tag values (e.g. layer vbs-enclave/confidential-vm/physical-attestation -> tee)
    to their current value, in place. Records what was rewritten in rec['_deprecated'] so validate.py can warn."""
    aliases = (taxonomy().get("deprecated_aliases") or {})
    for field, amap in aliases.items():
        vals = rec.get(field)
        if not isinstance(vals, list):
            continue
        out = []
        for v in vals:
            a = amap.get(v)
            if a:
                rec.setdefault("_deprecated", []).append(f"{field}:{v}->{a['to']}")
                for k2, v2 in (a.get("adds") or {}).items():
                    cur = rec.setdefault(k2, [])
                    if v2 not in cur:
                        cur.append(v2)
                v = a["to"]
            if v not in out:
                out.append(v)
        rec[field] = out
    return rec


def vocab(name: str) -> set:
    v = taxonomy()[name]
    return set(v.keys()) if isinstance(v, dict) else set(v)


_KW_CACHE: dict = {}


def _kw_re(k: str):
    """Whole-word match (plural s/es allowed). A trailing '*' in the taxonomy means prefix match."""
    k = str(k).lower()
    if k not in _KW_CACHE:
        if k.endswith("*"):
            pat = re.escape(k[:-1])
        else:
            pat = re.escape(k) + r"(?:e?s)?(?![a-z0-9])"
        _KW_CACHE[k] = re.compile(r"(?<![a-z0-9])" + pat)
    return _KW_CACHE[k]


def _kw_hits(text: str, entries: dict) -> list:
    t = " " + text.lower() + " "
    scored = []
    for key, spec in entries.items():
        kws = (spec or {}).get("keywords", []) if isinstance(spec, dict) else []
        # weight by keyword length so specific terms beat generic ones
        n = sum(len(str(k)) for k in kws if _kw_re(k).search(t))
        if n:
            scored.append((n, key))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [k for _, k in scored]


def suggest_tags(text: str) -> dict:
    """Keyword-based tag suggestions. Advisory only: an agent or human must confirm."""
    tax = taxonomy()
    out = {
        "layer": _kw_hits(text, tax["layer"])[:2],
        "interface": _kw_hits(text, tax["interface"])[:3],
        "violated_assumption": _kw_hits(text, tax["violated_assumption"])[:2],
        "root_cause": _kw_hits(text, tax["root_cause"])[:2],
        "discovery_method": _kw_hits(text, tax["discovery_method"])[:2],
    }
    # an interface implies its layer
    for i in out["interface"]:
        lay = tax["interface"][i].get("layer")
        if lay and lay not in out["layer"]:
            out["layer"].append(lay)
    return {k: v for k, v in out.items() if v}


# ---------------------------------------------------------------- text helpers
MD_LINK = re.compile(r"\[([^\]]*)\]\(([^)\s]+)\)")


def md_links(cell: str) -> list:
    return [(t, u) for t, u in MD_LINK.findall(cell)]


def md_plain(cell: str) -> str:
    s = MD_LINK.sub(lambda m: m.group(1), cell)
    s = re.sub(r"\*\*|__|`", "", s)
    s = re.sub(r"(?<!\w)\*(?!\s)|(?<=\S)\*(?!\w)", "", s)
    return re.sub(r"\s+", " ", s).strip()


def github_repos(text: str) -> list:
    out = []
    for o, r in GH_REPO_RE.findall(text):
        r = re.sub(r"\.git$", "", r)
        if o.lower() in {"advisories", "orgs", "topics", "features", "marketplace"}:
            continue
        slug = f"{o}/{r}"
        if slug not in out:
            out.append(slug)
    return out


# ---------------------------------------------------------------- http
_LAST_CALL: dict = {}


def http_json(url: str, *, method: str = "GET", body=None, headers=None,
              min_interval: float = 0.0, host_key: str | None = None,
              retries: int = 3, timeout: int = 60):
    """GET/POST JSON with polite spacing per host and simple retry on 429/5xx."""
    host_key = host_key or urllib.parse.urlparse(url).netloc
    wait = _LAST_CALL.get(host_key, 0) + min_interval - time.time()
    if wait > 0:
        time.sleep(wait)
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"User-Agent": "sandbox-vuln-kb/1.0", "Accept": "application/json"}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    hdrs.update(headers or {})
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                _LAST_CALL[host_key] = time.time()
                raw = resp.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            _LAST_CALL[host_key] = time.time()
            if e.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                time.sleep(int(e.headers.get("Retry-After", 0) or 0) or 6 * (attempt + 1))
                continue
            raise
        except urllib.error.URLError:
            if attempt < retries - 1:
                time.sleep(5 * (attempt + 1))
                continue
            raise


def http_text(url: str, **kw) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "sandbox-vuln-kb/1.0"})
    with urllib.request.urlopen(req, timeout=kw.get("timeout", 60)) as resp:
        return resp.read().decode("utf-8", "replace")


# ---------------------------------------------------------------- state & config
def load_state(name: str) -> dict:
    p = STATE / f"{name}.json"
    return json.loads(p.read_text()) if p.exists() else {}


def save_state(name: str, data: dict):
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / f"{name}.json").write_text(json.dumps(data, indent=2))


def sources_config() -> dict:
    return load_yaml(SOURCES_PATH) if SOURCES_PATH.exists() else {}


# ---------------------------------------------------------------- product matching
def products() -> list:
    return list(iter_records("product"))


def match_products(text: str, affected_pkgs: list | None = None, prods: list | None = None) -> list:
    """Return [(product_id, reason)] for advisory text / affected package names.

    Order of confidence: exact package/purl/repo identifier > keyword in text.
    """
    prods = prods if prods is not None else products()
    t = (text or "").lower()
    pk = {str(p).lower() for p in (affected_pkgs or [])}
    hits = []
    for p in prods:
        ids = p.get("identifiers") or {}
        reason = None
        for kind in ("osv", "purl", "github"):
            for v in ids.get(kind, []) or []:
                name = (v.get("name") if isinstance(v, dict) else v) or ""
                name = str(name).lower()
                if name and (name in pk or any(name in x for x in pk)):
                    reason = f"{kind}:{name}"
                    break
            if reason:
                break
        if not reason:
            for kw in ids.get("keywords", []) or []:
                kw = str(kw).lower()
                if len(kw) >= 4 and re.search(r"(?<![a-z0-9])" + re.escape(kw) + r"(?![a-z0-9])", t):
                    reason = f"keyword:{kw}"
                    break
        if reason:
            hits.append((p["id"], reason))
    return hits


def _union(a, b):
    out = list(a or [])
    for x in b or []:
        if x not in out:
            out.append(x)
    return out


def write_inbox(source: str, rec: dict, kind: str = "vuln") -> Path:
    """Write/merge a candidate record for agent or human triage.

    Candidates live in kb/_inbox/<vulns|works>/<id>.yaml; the same id from several feeds is
    merged (aliases, references, products and sources are unioned). Curated records are
    never modified here: the candidate notes that an upstream update exists.
    """
    rid = rec["id"]
    sub = "vulns" if kind == "vuln" else "works"
    p = DIRS["inbox"] / sub / f"{safe_filename(rid)}.yaml"
    rec.setdefault("type", kind)
    rec.setdefault("status", "candidate")
    rec["sources"] = _union(rec.get("sources"), [source])
    if p.exists():
        old = load_yaml(p) or {}
        for k in ("aliases", "references", "products", "sources", "match_reasons", "cwe", "links"):
            rec[k] = _union(old.get(k), rec.get(k))
        for k, v in old.items():
            if k not in rec or rec[k] in (None, "", [], {}):
                rec[k] = v
        if len(str(old.get("summary", ""))) > len(str(rec.get("summary", ""))):
            rec["summary"] = old["summary"]
    if kind == "vuln" and record_path("vuln", rid).exists():
        rec["_note"] = "already curated: review upstream changes and merge by hand or re-promote"
    rec.setdefault("ingested", today())
    text = " ".join(str(rec.get(k, "")) for k in ("title", "summary", "details"))
    rec["suggested_tags"] = suggest_tags(text)
    dump_yaml({k: v for k, v in rec.items() if v not in (None, "", [], {})}, p)
    return p
