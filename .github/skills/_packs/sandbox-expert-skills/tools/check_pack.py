"""Consistency gate for the sandbox-expert-skills pack (stdlib only). Exit 0 = clean, 1 = failures.

Usage: python check_pack.py [path/to/index.json]
"""
import json
import re
import sys
from pathlib import Path

DOMAIN_SECTIONS = ["Scope and mental model", "Attack surface map", "Hunt checklist", "Tools and harnesses",
                   "Severity notes", "Public case studies", "Hand-offs", "Sources"]
KINDS = {"domain", "method", "lesson"}
CLASS_RX = re.compile(r"\b([GOEAPILS][1-9])\b")
FENCE_RX = re.compile(r"```.*?```", re.S)


def frontmatter(text):
    m = re.match(r"^---\r?\n(.*?)\r?\n---", text, re.S)
    if not m:
        return None
    fields, key = {}, None
    for line in m.group(1).splitlines():
        kv = re.match(r"^([A-Za-z_-]+):\s*(.*)$", line)
        if kv:
            key = kv.group(1)
            fields[key] = kv.group(2).strip()
        elif key and line.startswith(" "):
            fields[key] = (fields[key] + " " + line.strip()).strip()
    for k, v in fields.items():
        if v.startswith((">", "|")):
            fields[k] = v.lstrip(">|-").strip()
        fields[k] = fields[k].strip('"')
    return fields


def headings(text):
    return [re.sub(r"^\d+\.\s*", "", h).strip() for h in re.findall(r"^## (.+)$", FENCE_RX.sub("", text), re.M)]


def section(text, title):
    m = re.search(rf"^## (?:\d+\.\s*)?{re.escape(title)}[^\n]*\n(.*?)(?=^## |\Z)", text, re.S | re.M)
    return m.group(1) if m else ""


def main(argv):
    index_path = Path(argv[0]) if argv else Path(__file__).resolve().parent.parent / "index.json"
    pack = index_path.parent
    index = json.loads(index_path.read_text(encoding="utf-8"))
    root = (pack / index.get("skills_root", ".")).resolve()
    kb = root / "sandbox-vuln-kb"
    problems = []

    model_text = (kb / "compartment" / "taxonomy" / "compartment_model.yaml").read_text(encoding="utf-8")
    classes = set(re.findall(r"^- code:\s*(\S+)", model_text, re.M))
    categories = set(re.findall(r"^  ([a-z]+):\n    name:", model_text.split("\narchetypes:")[0], re.M))
    taxonomy = (kb / "taxonomy" / "taxonomy.yaml").read_text(encoding="utf-8")
    layer_block = taxonomy.split("\nlayer:", 1)[1].split("\n\n", 1)[0] if "\nlayer:" in taxonomy else ""
    layers = set(re.findall(r"^  ([a-z][a-z0-9-]*):", layer_block, re.M))
    if not classes or not categories or not layers:
        problems.append("could not read classes, categories or layers from the compartment model and KB taxonomy")

    entries = {s["name"]: s for s in index.get("skills", [])}
    on_disk = sorted(p.parent.name for p in root.glob("*/SKILL.md"))
    all_skills = set(on_disk) | {(frontmatter(p.read_text(encoding="utf-8")) or {}).get("name")
                                 for p in root.glob("*/*/SKILL.md")}
    for name, entry in entries.items():
        where = f"index {name}"
        skill_md = root / entry.get("path", "")
        if not skill_md.is_file():
            problems.append(f"{where}: path {entry.get('path')} does not resolve against skills_root")
            continue
        if entry.get("kind") not in KINDS:
            problems.append(f"{where}: kind must be one of {sorted(KINDS)}")
        folder = skill_md.parent
        refs_disk = sorted(p.relative_to(root).as_posix() for p in folder.rglob("*")
                           if p.is_file() and p.name != "SKILL.md")
        refs_index = sorted(entry.get("references") or [])
        if refs_disk != refs_index:
            problems.append(f"{where}: references {refs_index} differ from files on disk {refs_disk}")
        for ref in refs_index:
            if not (root / ref).is_file():
                problems.append(f"{where}: reference {ref} does not resolve")

        text = skill_md.read_text(encoding="utf-8")
        fm = frontmatter(text)
        if not fm or fm.get("name") != folder.name:
            problems.append(f"{name}: frontmatter name must equal the folder name")
        if not fm or not fm.get("description"):
            problems.append(f"{name}: empty frontmatter description")
        elif " ".join(entry.get("description", "").split()) != " ".join(fm["description"].split()):
            problems.append(f"{where}: description differs from frontmatter")
        if entry.get("lines") != len(text.splitlines()):
            problems.append(f"{where}: lines {entry.get('lines')} != {len(text.splitlines())}")
        if not re.search(r"^Internal overlay:", text, re.M):
            problems.append(f"{name}: missing a line starting 'Internal overlay:'")

        hs = headings(text)
        if entry.get("kind") == "domain":
            for want in DOMAIN_SECTIONS:
                if not any(h.startswith(want) for h in hs):
                    problems.append(f"{name}: domain skill missing section '{want}'")
        elif len(hs) < 2 or not hs[-2].startswith("Hand-offs") or not hs[-1].startswith("Sources"):
            problems.append(f"{name}: method and lesson skills must end with Hand-offs then Sources")

        prose = FENCE_RX.sub("", "\n".join(p.read_text(encoding="utf-8") for p in folder.rglob("*.md")))
        for code in sorted(set(CLASS_RX.findall(prose)) - classes):
            problems.append(f"{name}: cites class {code}, which is not in compartment_model.yaml")
        for value in re.findall(r"\bCAT:([a-z][a-z-]*)", prose):
            if value not in categories:
                problems.append(f"{name}: CAT:{value} is not a model category")
        for key, value in re.findall(r"(?:^\s*-?\s*|`)(layer|category):\s*`?([a-z][a-z0-9-]*)", prose, re.M):
            allowed = layers if key == "layer" else categories
            if value not in allowed:
                problems.append(f"{name}: {key}: {value} is not valid (TEE forms belong in tee_form; vbs-enclave is retired)")
        for target in re.findall(r"\*\*([a-z0-9][a-z0-9-]+)\*\*", section(text, "Hand-offs")):
            if target not in all_skills and target != name:
                problems.append(f"{name}: hand-off to unknown skill {target}")

    for key in ("route_by_category", "route_by_campaign_phase"):
        routes = index.get(key) or {}
        targets = [t for v in routes.values() for t in (v if isinstance(v, list) else [v])]
        for target in targets:
            if target not in entries:
                problems.append(f"index {key}: route target {target} is not a pack skill")

    readme = (pack / "README.md").read_text(encoding="utf-8")
    count = re.search(r"(\d+) skills", readme)
    if not count or int(count.group(1)) != len(entries):
        problems.append(f"README: skill count {count.group(1) if count else 'missing'} != {len(entries)} in index.json")
    table = set(re.findall(r"^\| `([a-z0-9-]+)` \|", readme, re.M))
    if table != set(entries):
        problems.append(f"README: table skills differ from index.json ({sorted(table ^ set(entries))})")

    for p in problems:
        print(f"FAIL\t{p}")
    print(f"check_pack: {len(entries)} skills, {len(problems)} problem(s)", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
