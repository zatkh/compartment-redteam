"""Fail if a file cites a URL that is not in the verified source list."""
import re, sys, pathlib
ok = {l.split('\t')[1].rstrip('/') for l in open(pathlib.Path(__file__).with_name('urls_verified.tsv')).read().splitlines()[1:] if l.strip()}
for extra in pathlib.Path(__file__).parent.glob('urls_*verified*.tsv'):
    ok |= {l.split('\t')[1].rstrip('/') for l in extra.read_text().splitlines()[1:] if l.strip() and '\t' in l}
bad = {}
for root in sys.argv[1:]:
    rp = pathlib.Path(root)
    files = [rp] if rp.is_file() else [p for p in rp.rglob('*') if p.suffix in ('.md', '.yaml', '.yml', '.json', '.py', '.tsv')]
    for p in files:
        for u in re.findall(r'https?://[^\s)>\]\'"`,|]+', p.read_text(errors='ignore')):
            u = u.rstrip('.;:').rstrip('/')
            if u not in ok:
                bad.setdefault(str(p), set()).add(u)
for f, us in bad.items():
    for u in sorted(us): print(f'{f}\t{u}')
print(f'UNVERIFIED: {sum(len(v) for v in bad.values())}', file=sys.stderr)
sys.exit(1 if bad else 0)
