"""Leak gate: fail if public files contain organisation-internal material.

The term list is PRIVATE and is never committed to the public repo. It is read from
  $SVKB_PRIVATE_DIR/leak_terms.txt   (or --terms <file>)
Line formats (one per line, '#' starts a comment):
  term:<regex>                 hard fail when the regex matches (case-insensitive unless it starts with (?-i))
  pair:<regexA> && <regexB>    hard fail when both match in the same paragraph (aggregation / mosaic risk)
  allow:<exact substring>      ignore a line that contains this reviewed substring
Built-in generic checks run even without a term list (internal hosts, classification banners, work-item and
case references, e-mail addresses). Exit 0 = clean, 1 = findings, 2 = usage error.
Usage: python leak_gate.py <file-or-folder> [...] [--terms FILE] [--require-terms]
"""
import os, re, sys, pathlib

BUILTIN_HARD = [
    (r"https?://[^\s)>\]]*(eng\.ms|aka\.ms|dev\.azure\.com|visualstudio\.com|sharepoint\.com|\.corp\.|/wiki/internal)", "internal host or link"),
    (r"\b(microsoft|company|org)\s+(confidential|internal only)\b", "classification banner"),
    (r"\bMSRC\s*(case|#)\s*\d+", "MSRC case number"),
    (r"\b(ADO|work item|WI)\s*#?\s*\d{6,}\b", "work-item number"),
    (r"\U0001F512", "lock marker used for internal facts"),
]
BUILTIN_WARN = [
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "e-mail address"),
]
EXTS = {".md", ".yaml", ".yml", ".json", ".py", ".txt", ".tsv", ".html", ".csv"}


def load_terms(path):
    terms, pairs, allow = [], [], []
    for raw in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        kind, _, body = line.partition(":")
        body = body.strip()
        if kind == "term":
            terms.append(body)
        elif kind == "pair" and "&&" in body:
            a, b = (s.strip() for s in body.split("&&", 1))
            pairs.append((a, b))
        elif kind == "allow":
            allow.append(body)
    return terms, pairs, allow


def compile_rx(rx):
    if rx.startswith("(?-i)"):
        return re.compile(rx[5:])
    return re.compile(rx, re.I)


def files_of(roots):
    for root in roots:
        p = pathlib.Path(root)
        if p.is_file():
            yield p
        else:
            for f in sorted(p.rglob("*")):
                if f.is_file() and f.suffix.lower() in EXTS and f.name != "leak_terms.txt":
                    yield f


def main(argv):
    args, terms_file, require = [], None, False
    it = iter(argv)
    for a in it:
        if a == "--terms":
            terms_file = next(it, None)
        elif a == "--require-terms":
            require = True
        else:
            args.append(a)
    if not args:
        print(__doc__)
        return 2
    if terms_file is None and os.environ.get("SVKB_PRIVATE_DIR"):
        cand = pathlib.Path(os.environ["SVKB_PRIVATE_DIR"]) / "leak_terms.txt"
        terms_file = str(cand) if cand.exists() else None
    terms, pairs, allow = ([], [], [])
    if terms_file:
        terms, pairs, allow = load_terms(terms_file)
    elif require:
        print("leak_gate: no private term list found (set SVKB_PRIVATE_DIR or --terms)", file=sys.stderr)
        return 2
    else:
        print("leak_gate: WARNING running built-in checks only; private term list not loaded", file=sys.stderr)

    hard = [(compile_rx(r), why) for r, why in BUILTIN_HARD] + [(compile_rx(t), "private term") for t in terms]
    warn = [(compile_rx(r), why) for r, why in BUILTIN_WARN]
    prs = [(compile_rx(a), compile_rx(b), f"pair: {a} && {b}") for a, b in pairs]
    me = pathlib.Path(__file__).resolve()
    n_hard = n_warn = 0
    for f in files_of(args):
        if f.resolve() == me:
            continue
        text = f.read_text(encoding="utf-8", errors="ignore")
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            if any(s in line for s in allow):
                continue
            for rx, why in hard:
                m = rx.search(line)
                if m:
                    n_hard += 1
                    print(f"FAIL\t{f}:{i}\t{why}\t{m.group(0)[:60]}")
            for rx, why in warn:
                m = rx.search(line)
                if m:
                    n_warn += 1
                    print(f"WARN\t{f}:{i}\t{why}\t{m.group(0)[:60]}")
        # paragraph-level co-occurrence (aggregation risk)
        start = 1
        for para in re.split(r"\n\s*\n", text):
            if prs and not any(s in para for s in allow):
                for ra, rb, why in prs:
                    ma, mb = ra.search(para), rb.search(para)
                    if ma and mb:
                        n_hard += 1
                        print(f"FAIL\t{f}:~{start}\t{why}\t{ma.group(0)[:30]} + {mb.group(0)[:30]}")
            start += para.count("\n") + 2
    print(f"leak_gate: {n_hard} failing, {n_warn} warnings, private terms loaded: {bool(terms_file)}", file=sys.stderr)
    return 1 if n_hard else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
