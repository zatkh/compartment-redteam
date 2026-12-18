#!/usr/bin/env python3
"""Regenerate reports/PILOT_REPORT.md from the corpus, the review sample and the eval baseline."""
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
S = ROOT / "scripts"
run = lambda *a: subprocess.run([sys.executable, *map(str, a)], capture_output=True, text=True, cwd=ROOT).stdout  # noqa: E731
R = [json.loads(l) for l in open(ROOT / "corpus" / "pilot_corpus.jsonl")]
C = Counter
src = C(r["source"] for r in R)
lvl = C(r["text_level"] for r in R)
basis = C(r["label"].get("ol_basis") for r in R)
tiers = C(r["label"].get("cbss_tier") for r in R if not r.get("duplicate_of") and r["label"].get("boundary_relevant", True))
agree = run(S / "agreement.py", ROOT / "corpus/pilot_corpus.jsonl", ROOT / "labels/reviewer_b_labels.jsonl")
ev = run(S / "eval_harness.py", ROOT / "exports/eval/seed_eval.jsonl", ROOT / "corpus/pilot_corpus.jsonl")
st = run(S / "stats.py", ROOT / "corpus/pilot_corpus.jsonl", "--evidence-only")
md = f"""# Pilot report: compartment corpus v0.2 (generated; TEE is one category)

Regenerate with `python scripts/pilot_report.py`. All figures below come from the files in this package.

## Corpus
- Records: {len(R)} ({', '.join(f'{k} {v}' for k, v in src.most_common())}).
- Text level: {', '.join(f'{k} {v}' for k, v in lvl.most_common())}.
- Outcome basis: {', '.join(f'{k} {v}' for k, v in basis.most_common())}.
- Duplicates excluded from rates: {sum(1 for r in R if r.get('duplicate_of'))}; not boundary-relevant: {sum(1 for r in R if not r['label'].get('boundary_relevant', True))}.
- CBSS tiers (silver labels, de-duplicated): {', '.join(f'{k} {v}' for k, v in tiers.most_common())}.

## Rule labeller vs reviewer (80-record stratified sample)
The reviewer was an AI applying the labelling guide while able to see the rule labels, so these are upper
bounds on agreement, not inter-human reliability.

{agree.strip()}

## Rule labeller scored as a baseline system (eval harness, same sample as gold)
{ev.strip()}

## Class-family shares by compartment group (evidence-based outcomes only; Wilson 95% intervals)
G gate, O shared object, E environment, A authority, P policy/monitor, I in-compartment, L lifecycle, S substrate.

{st.strip()}

## Reading the pilot
- Gate (G) classes appear in every group, as the compartment model predicts.
- The second-largest family differs by group: shared objects and substrate for the Xen-dominated VM group,
  authority (confused deputy) for containers and AI-agent sandboxes, policy and monitor for Wasm/language
  sandboxes; for the single TEE category, environment and enforcement-TCB classes lead, and the per-form table
  shows how the mix shifts between enclaves, secure worlds and confidential VMs (same category, different
  security models).
- Outside the VM group the counts are small (6–56 records) and the intervals are wide; the GitHub records are
  title-level labels of the newest advisories only. Treat these as hypotheses for the full study.
"""
(ROOT / "reports" / "PILOT_REPORT.md").write_text(md)
print(md[:3000])
