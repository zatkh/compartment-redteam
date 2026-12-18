#!/usr/bin/env python3
"""Pull new public vulnerabilities and papers into kb/_inbox for triage.

  python scripts/ingest.py all            # every enabled source in config/sources.yaml
  python scripts/ingest.py osv|ghsa|nvd|cvelist|msrc|kev-epss|papers [--since YYYY-MM-DD]

Each source keeps a cursor in .state/<source>.json so daily runs fetch only deltas.
Parsers are pure functions (parse_*) so they can be tested offline on fixtures.
Nothing here writes curated records: output goes to kb/_inbox/{vulns,works}/.
Environment: NVD_API_KEY, GITHUB_TOKEN, S2_API_KEY, OPENALEX_API_KEY (all optional).
"""
import csv
import datetime as dt
import gzip
import io
import json
import os
import re
import subprocess
import sys
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

from kb_common import (CVE_RE, DIRS, ROOT, http_json, iter_records, load_state, match_products,
                       products, record_path, save_state, slugify, sources_config, today, write_inbox, dump_yaml, load_yaml)

UTC = dt.timezone.utc


def _now():
    return dt.datetime.now(UTC)


def _since(state, args_since, default_days):
    if args_since:
        return dt.datetime.fromisoformat(args_since).replace(tzinfo=UTC)
    if state.get("cursor"):
        return dt.datetime.fromisoformat(state["cursor"])
    return _now() - dt.timedelta(days=default_days)


def _canonical_id(rid, aliases):
    cves = [a for a in [rid, *aliases] if CVE_RE.fullmatch(a or "")]
    if cves:
        return cves[0], [a for a in [rid, *aliases] if a != cves[0]]
    return rid, [a for a in aliases if a != rid]


# ======================================================================= OSV.dev
def parse_osv(v: dict, product_id: str | None = None) -> dict:
    rid, aliases = _canonical_id(v["id"], v.get("aliases", []))
    sev = v.get("severity") or []
    cwe = sorted({c for c in (v.get("database_specific") or {}).get("cwe_ids", []) or []})
    return {
        "id": rid, "aliases": aliases, "summary": v.get("summary") or (v.get("details") or "")[:300],
        "details": (v.get("details") or "")[:4000], "published": v.get("published"), "modified": v.get("modified"),
        "affected": [{"package": a.get("package"), "ranges": a.get("ranges"), "versions": (a.get("versions") or [])[:20]}
                     for a in v.get("affected", [])],
        "references": [r.get("url") for r in v.get("references", []) if r.get("url")],
        "cwe": cwe, "cvss": {"vectors": [s.get("score") for s in sev]} if sev else None,
        "products": [product_id] if product_id else [], "match_reasons": [f"osv-package:{product_id}"] if product_id else [],
    }


def ingest_osv(args, cfg):
    state = load_state("osv")
    seen = state.get("seen", {})
    queries, owners = [], []
    for p in products():
        for o in (p.get("identifiers") or {}).get("osv", []) or []:
            q = {"package": {"ecosystem": o["ecosystem"], "name": o["name"]}}
            if o["ecosystem"] == "GIT":
                if not o.get("version"):
                    continue  # OSV GIT queries need a tag/version; add `version:` to the identifier to enable
                q["version"] = o["version"]
            queries.append(q)
            owners.append(p["id"])
    n_new = 0
    for i in range(0, len(queries), 100):
        batch = queries[i:i + 100]
        res = http_json("https://api.osv.dev/v1/querybatch", method="POST", body={"queries": batch})
        for q_owner, r in zip(owners[i:i + 100], res.get("results", [])):
            for v in r.get("vulns", []) or []:
                if seen.get(v["id"]) == v.get("modified"):
                    continue
                full = http_json(f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(v['id'])}")
                write_inbox("osv", parse_osv(full, q_owner))
                seen[v["id"]] = v.get("modified")
                n_new += 1
    save_state("osv", {"seen": seen, "cursor": _now().isoformat()})
    return n_new


# ======================================================================= GitHub advisories
def parse_ghsa(a: dict, prods=None) -> dict:
    rid, aliases = _canonical_id(a.get("ghsa_id"), [a.get("cve_id")] if a.get("cve_id") else [])
    pkgs = [(v.get("package") or {}).get("name") for v in a.get("vulnerabilities", []) or [] if v.get("package")]
    text = f"{a.get('summary', '')} {a.get('description', '')} {a.get('source_code_location', '')}"
    hits = match_products(text, pkgs, prods)
    return {
        "id": rid, "aliases": [x for x in aliases if x], "summary": a.get("summary"),
        "details": (a.get("description") or "")[:4000], "published": a.get("published_at"), "modified": a.get("updated_at"),
        "affected": [{"package": v.get("package"), "vulnerable": v.get("vulnerable_version_range"),
                      "patched": v.get("first_patched_version")} for v in a.get("vulnerabilities", []) or []],
        "references": [a.get("html_url"), *(a.get("references") or [])],
        "cwe": [c.get("cwe_id") for c in a.get("cwes", []) or [] if c.get("cwe_id")],
        "cvss": {"score": (a.get("cvss") or {}).get("score"), "vector": (a.get("cvss") or {}).get("vector_string")},
        "exploit": {"epss": ((a.get("epss") or [{}])[0] or {}).get("percentage") if isinstance(a.get("epss"), list) else None},
        "products": [h[0] for h in hits], "match_reasons": [h[1] for h in hits],
    }


def ingest_ghsa(args, cfg):
    state = load_state("ghsa")
    since = _since(state, args.since, 30).date().isoformat()
    hdr = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if os.environ.get("GITHUB_TOKEN"):
        hdr["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    prods = products()
    n = 0
    # 1) global advisory DB, by affected package name
    pkgs = sorted({o["name"] for p in prods for o in (p.get("identifiers") or {}).get("osv", []) or []
                   if o.get("ecosystem") not in ("GIT", "Linux")})
    for i in range(0, len(pkgs), 50):
        q = urllib.parse.urlencode({"affects": ",".join(pkgs[i:i + 50]), "modified": f">={since}", "per_page": 100})
        for a in http_json(f"https://api.github.com/advisories?{q}", headers=hdr, min_interval=1) or []:
            rec = parse_ghsa(a, prods)
            if rec["products"]:
                write_inbox("ghsa", rec)
                n += 1
    # 2) repository advisories (many sandbox projects publish only here)
    for p in prods:
        for repo in (p.get("identifiers") or {}).get("github", []) or []:
            try:
                res = http_json(f"https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100",
                                headers=hdr, min_interval=1)
            except Exception as e:  # 404 for repos without advisories, 401 without token on some repos
                print(f"  ghsa {repo}: {e}", file=sys.stderr)
                continue
            for a in res or []:
                if (a.get("updated_at") or "") < since:
                    continue
                rec = parse_ghsa(a, prods)
                rec["products"] = list(dict.fromkeys([p["id"], *rec["products"]]))
                write_inbox("ghsa", rec)
                n += 1
    save_state("ghsa", {"cursor": _now().isoformat()})
    return n


# ======================================================================= NVD API 2.0
def parse_nvd(item: dict, prods=None) -> dict:
    c = item["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    cpes = [m.get("criteria") for cfg in c.get("configurations", []) for n in cfg.get("nodes", [])
            for m in n.get("cpeMatch", []) if m.get("vulnerable")]
    hits = match_products(desc + " " + " ".join(cpes), [], prods)
    for p in prods or []:
        for cp in (p.get("identifiers") or {}).get("cpe", []) or []:
            if any(x.startswith(cp) for x in cpes) and p["id"] not in [h[0] for h in hits]:
                hits.append((p["id"], f"cpe:{cp}"))
    metrics = c.get("metrics", {})
    cvss = None
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        if metrics.get(k):
            d = metrics[k][0]["cvssData"]
            cvss = {"version": d.get("version"), "score": d.get("baseScore"), "vector": d.get("vectorString")}
            break
    cwe = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", []) if d["value"].startswith("CWE-")})
    return {"id": c["id"], "summary": desc[:600], "details": desc, "published": c.get("published"),
            "modified": c.get("lastModified"), "cwe": cwe, "cvss": cvss, "cpe": cpes[:30],
            "references": [r["url"] for r in c.get("references", [])][:30],
            "exploit": {"kev": bool(c.get("cisaExploitAdd"))},
            "products": [h[0] for h in hits], "match_reasons": [h[1] for h in hits]}


def ingest_nvd(args, cfg):
    state = load_state("nvd")
    start = _since(state, args.since, 7)
    end = _now()
    key = os.environ.get("NVD_API_KEY")
    hdr = {"apiKey": key} if key else {}
    gap = 0.7 if key else 6.5  # NVD: 50 vs 5 requests per rolling 30 s
    prods = products()
    n = 0
    while start < end:
        chunk_end = min(start + dt.timedelta(days=119), end)  # API max range is 120 days
        idx, total = 0, 1
        while idx < total:
            q = urllib.parse.urlencode({"lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
                                        "lastModEndDate": chunk_end.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
                                        "resultsPerPage": 2000, "startIndex": idx})
            res = http_json(f"https://services.nvd.nist.gov/rest/json/cves/2.0?{q}", headers=hdr, min_interval=gap)
            total = res.get("totalResults", 0)
            for item in res.get("vulnerabilities", []):
                rec = parse_nvd(item, prods)
                if rec["products"]:
                    write_inbox("nvd", rec)
                    n += 1
            idx += res.get("resultsPerPage", 2000) or 2000
        start = chunk_end
    save_state("nvd", {"cursor": end.isoformat()})
    return n


# ======================================================================= CVE List V5 (local git clone)
def parse_cve5(rec: dict, prods=None) -> dict:
    meta = rec.get("cveMetadata", {})
    cna = rec.get("containers", {}).get("cna", {})
    desc = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    aff = cna.get("affected", []) or []
    names = [f"{a.get('vendor', '')} {a.get('product', '')}" for a in aff]
    purls = [a.get("packageURL") for a in aff if a.get("packageURL")]
    hits = match_products(f"{cna.get('title', '')} {desc} {' '.join(names)}", purls, prods)
    cwe = sorted({d.get("cweId") for pt in cna.get("problemTypes", []) for d in pt.get("descriptions", []) if d.get("cweId")})
    return {"id": meta.get("cveId"), "title": cna.get("title"), "summary": desc[:600], "details": desc,
            "published": meta.get("datePublished"), "modified": meta.get("dateUpdated"),
            "affected": [{"vendor": a.get("vendor"), "product": a.get("product"), "versions": (a.get("versions") or [])[:10]}
                         for a in aff], "cwe": cwe,
            "references": [r.get("url") for r in cna.get("references", [])][:30],
            "products": [h[0] for h in hits], "match_reasons": [h[1] for h in hits]}


def cve5_path(repo: Path, cve_id: str) -> Path:
    _, year, num = cve_id.split("-")
    return repo / "cves" / year / f"{int(num) // 1000}xxx" / f"{cve_id}.json"


def ingest_cvelist(args, cfg):
    repo = Path(os.path.expanduser((cfg.get("cvelist") or {}).get("path", "~/data/cvelistV5")))
    if not repo.exists():
        print(f"  cvelist: clone https://github.com/CVEProject/cvelistV5 to {repo} first (or set sources.yaml cvelist.path)", file=sys.stderr)
        return 0
    subprocess.run(["git", "-C", str(repo), "pull", "--ff-only", "-q"], check=False)
    state = load_state("cvelist")
    since = _since(state, args.since, 7).isoformat()
    ids = set()
    delta = repo / "cves" / "deltaLog.json"
    if delta.exists() and not args.full:
        for entry in json.loads(delta.read_text()):
            if (entry.get("fetchTime") or "") < since[:19]:
                continue
            for k in ("new", "updated"):
                ids |= {x.get("cveId") for x in entry.get(k, []) if x.get("cveId")}
        paths = [cve5_path(repo, i) for i in ids]
    else:  # full scan (first run): walk recent years
        start_year = int((cfg.get("cvelist") or {}).get("full_scan_from_year", 2020))
        paths = [p for y in range(start_year, _now().year + 1) for p in (repo / "cves" / str(y)).glob("*/*.json")]
    prods = products()
    n = 0
    for p in paths:
        if not p.exists():
            continue
        rec = parse_cve5(json.loads(p.read_text()), prods)
        if rec["products"]:
            write_inbox("cvelist", rec)
            n += 1
    save_state("cvelist", {"cursor": _now().isoformat()})
    return n


# ======================================================================= MSRC (CVRF v3)
def parse_msrc(doc: dict, prods=None) -> list:
    names = {p["ProductID"]: p.get("Value", "") for p in (doc.get("ProductTree") or {}).get("FullProductName", [])}
    out = []
    for v in doc.get("Vulnerability", []) or []:
        title = (v.get("Title") or {}).get("Value", "")
        pids = [pid for ps in v.get("ProductStatuses", []) or [] for pid in ps.get("ProductID", []) or []]
        pnames = sorted({names.get(i, "") for i in pids})[:40]
        desc = " ".join(n.get("Value", "") for n in v.get("Notes", []) or [] if n.get("Type") in (1, 2, "Description"))
        hits = []
        for p in prods or []:
            for m in (p.get("identifiers") or {}).get("msrc", []) or []:
                if m.lower() in title.lower() or any(m.lower() in x.lower() for x in pnames):
                    hits.append((p["id"], f"msrc:{m}"))
                    break
        hits += [h for h in match_products(title, [], prods) if h[0] not in [x[0] for x in hits]]
        if not v.get("CVE"):
            continue
        out.append({"id": v["CVE"], "title": title, "summary": f"{title}. {re.sub('<[^>]+>', ' ', desc)[:400]}".strip(),
                    "affected": [{"product": x} for x in pnames[:15]],
                    "references": [f"https://msrc.microsoft.com/update-guide/vulnerability/{v['CVE']}"],
                    "cwe": [c.get("ID") for c in v.get("CWE", []) or [] if c.get("ID")],
                    "products": [h[0] for h in hits], "match_reasons": [h[1] for h in hits]})
    return out


def ingest_msrc(args, cfg):
    base = (cfg.get("msrc") or {}).get("base", "https://api.msrc.microsoft.com/cvrf/v3.0")
    months = []
    d = _now().date().replace(day=1)
    for _ in range(int((cfg.get("msrc") or {}).get("months_back", 2))):
        months.append(d.strftime("%Y-%b"))
        d = (d - dt.timedelta(days=1)).replace(day=1)
    prods = products()
    n = 0
    for m in months:
        try:
            doc = http_json(f"{base}/cvrf/{m}", headers={"Accept": "application/json"}, min_interval=1)
        except Exception as e:
            print(f"  msrc {m}: {e}", file=sys.stderr)
            continue
        for rec in parse_msrc(doc or {}, prods):
            if rec["products"]:
                write_inbox("msrc", rec)
                n += 1
    save_state("msrc", {"cursor": _now().isoformat(), "months": months})
    return n


# ======================================================================= KEV + EPSS enrichment
def parse_kev(doc: dict) -> dict:
    return {v["cveID"]: {"date_added": v.get("dateAdded"), "ransomware": v.get("knownRansomwareCampaignUse"),
                         "vendor": v.get("vendorProject"), "product": v.get("product")}
            for v in doc.get("vulnerabilities", [])}


def parse_epss_csv(text: str) -> dict:
    rows = [l for l in text.splitlines() if l and not l.startswith("#")]
    out = {}
    for r in csv.DictReader(rows):
        try:
            out[r["cve"]] = (float(r["epss"]), float(r["percentile"]))
        except (KeyError, ValueError):
            continue
    return out


def enrich(paths, kev, epss):
    changed = 0
    for p in paths:
        r = load_yaml(p)
        ids = [r.get("id"), *(r.get("aliases") or [])]
        ex = dict(r.get("exploit") or {})
        before = dict(ex)
        for i in ids:
            if i in kev:
                ex.update({"kev": True, "kev_date_added": kev[i]["date_added"], "status": "kev-listed"})
            if i in epss:
                ex.update({"epss": epss[i][0], "epss_percentile": epss[i][1], "epss_date": today()})
        if ex != before:
            r["exploit"] = ex
            dump_yaml(r, p)
            changed += 1
    return changed


def ingest_kev_epss(args, cfg):
    import urllib.request
    kev = parse_kev(http_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"))
    req = urllib.request.Request("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
                                 headers={"User-Agent": "sandbox-vuln-kb/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        epss = parse_epss_csv(gzip.decompress(resp.read()).decode())
    paths = list(DIRS["vuln"].glob("*.yaml")) + list((DIRS["inbox"] / "vulns").glob("*.yaml"))
    n = enrich(paths, kev, epss)
    # KEV entries that match our products but are not in the KB yet
    prods = products()
    known = {pp.stem for pp in paths}
    for cve, k in kev.items():
        if cve in known:
            continue
        hits = match_products(f"{k['vendor']} {k['product']}", [], prods)
        if hits:
            write_inbox("kev", {"id": cve, "summary": f"KEV: {k['vendor']} {k['product']}",
                                "exploit": {"kev": True, "status": "kev-listed", "kev_date_added": k["date_added"]},
                                "products": [h[0] for h in hits], "match_reasons": [h[1] for h in hits]})
            n += 1
    save_state("kev-epss", {"cursor": _now().isoformat()})
    return n


# ======================================================================= papers
RELEVANCE = re.compile(r"sandbox|isolat|escape|hypervisor|virtual machine|microvm|enclave|\btee\b|confidential (vm|computing)|"
                       r"trusted execution|container|wasm|webassembly|seccomp|syscall|agent.{0,40}(tool|mcp|inject)|"
                       r"prompt injection|\bmcp\b|virtio|vmm|attestation|sev-snp|\btdx\b|side.channel", re.I)


def parse_arxiv(atom: str) -> list:
    ns = {"a": "http://www.w3.org/2005/Atom"}
    out = []
    for e in ET.fromstring(atom).findall("a:entry", ns):
        aid = re.sub(r"v\d+$", "", (e.findtext("a:id", "", ns) or "").rsplit("/", 1)[-1])
        title = re.sub(r"\s+", " ", e.findtext("a:title", "", ns)).strip()
        abs_ = re.sub(r"\s+", " ", e.findtext("a:summary", "", ns)).strip()
        out.append({"arxiv": aid, "title": title, "summary": abs_[:1500],
                    "published": e.findtext("a:published", "", ns),
                    "links": [f"https://arxiv.org/abs/{aid}"],
                    "code_repos": sorted(set(re.findall(r"github\.com/([\w.-]+/[\w.-]+)", abs_)))})
    return out


def _paper_candidate(p, source):
    text = f"{p.get('title', '')} {p.get('summary', '')}"
    if not RELEVANCE.search(text):
        return None
    year = (p.get("published") or str(p.get("year") or ""))[:4]
    rec = {"id": f"{slugify(p['title'])[:50]}-{year or 'nd'}", "type": "work", "kind": "paper", "title": p["title"],
           "year": int(year) if year.isdigit() else None, "venue": p.get("venue"), "summary": p.get("summary", ""),
           "arxiv": p.get("arxiv"), "doi": p.get("doi"), "s2_id": p.get("s2_id"),
           "links": p.get("links", []), "code": {"repos": p.get("code_repos", [])}}
    if record_path("work", rec["id"]).exists():
        return None
    return write_inbox(source, rec, kind="work")


def ingest_papers(args, cfg):
    pc = cfg.get("papers") or {}
    n = 0
    # arXiv (≈1 request / 3 s)
    for q in pc.get("arxiv_queries", []):
        url = "http://export.arxiv.org/api/query?" + urllib.parse.urlencode(
            {"search_query": q, "sortBy": "submittedDate", "sortOrder": "descending", "max_results": pc.get("arxiv_max", 50)})
        import urllib.request
        import time
        time.sleep(3.1)
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "sandbox-vuln-kb/1.0"}), timeout=60) as r:
            for p in parse_arxiv(r.read().decode()):
                n += bool(_paper_candidate(p, "arxiv"))
    # Semantic Scholar: who cites our anchor works? (citation-graph discovery)
    hdr = {"x-api-key": os.environ["S2_API_KEY"]} if os.environ.get("S2_API_KEY") else {}
    for anchor in pc.get("s2_citation_anchors", []):
        try:
            res = http_json(f"https://api.semanticscholar.org/graph/v1/paper/{urllib.parse.quote(anchor)}/citations?"
                            "fields=title,year,venue,externalIds,abstract,url&limit=100", headers=hdr, min_interval=1.1)
        except Exception as e:
            print(f"  s2 {anchor}: {e}", file=sys.stderr)
            continue
        for c in (res or {}).get("data", []):
            cp = c.get("citingPaper") or {}
            if not cp.get("title"):
                continue
            ext = cp.get("externalIds") or {}
            n += bool(_paper_candidate({"title": cp["title"], "summary": cp.get("abstract") or "", "year": cp.get("year"),
                                        "venue": cp.get("venue"), "doi": ext.get("DOI"), "arxiv": ext.get("ArXiv"),
                                        "s2_id": cp.get("paperId"), "links": [cp.get("url")] if cp.get("url") else []},
                                       "s2"))
    # DBLP: venue proceedings
    for q in pc.get("dblp_queries", []):
        res = http_json("https://dblp.org/search/publ/api?" + urllib.parse.urlencode({"q": q, "format": "json", "h": 100}),
                        min_interval=2)
        hits = (((res or {}).get("result") or {}).get("hits") or {}).get("hit", []) or []
        for h in hits:
            info = h.get("info", {})
            if str(info.get("year", "0")) < str(pc.get("dblp_min_year", _now().year - 1)):
                continue
            n += bool(_paper_candidate({"title": re.sub(r"\.$", "", info.get("title", "")), "summary": info.get("title", ""),
                                        "year": info.get("year"), "venue": info.get("venue"), "doi": info.get("doi"),
                                        "links": [info.get("ee")] if isinstance(info.get("ee"), str) else []}, "dblp"))
    save_state("papers", {"cursor": _now().isoformat()})
    return n


SOURCES = {"osv": ingest_osv, "ghsa": ingest_ghsa, "nvd": ingest_nvd, "cvelist": ingest_cvelist,
           "msrc": ingest_msrc, "kev-epss": ingest_kev_epss, "papers": ingest_papers}


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("source", choices=[*SOURCES, "all"])
    ap.add_argument("--since")
    ap.add_argument("--full", action="store_true", help="cvelist: full scan instead of deltaLog")
    args = ap.parse_args()
    cfg = sources_config()
    order = ["cvelist", "nvd", "osv", "ghsa", "msrc", "papers", "kev-epss"]
    todo = [s for s in order if (cfg.get(s) or {}).get("enabled", True)] if args.source == "all" else [args.source]
    report = {}
    for s in todo:
        try:
            report[s] = SOURCES[s](args, cfg)
        except Exception as e:  # one failing feed must not stop the daily run
            report[s] = f"error: {e}"
        print(f"{s}: {report[s]}")
    (ROOT / ".state").mkdir(exist_ok=True)
    (ROOT / ".state" / "last_ingest.json").write_text(json.dumps({"date": today(), "report": report}, indent=2))


if __name__ == "__main__":
    main()
