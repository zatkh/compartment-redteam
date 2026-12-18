# Daily round checklist

## Before the round
- [ ] Pick cells from `kbq.py gaps`, `kbq.py variants` and archive cells with few hits; give each red cell a disjoint set of hunt units.
- [ ] Fix budgets (equal per cell) and model families (no family both hunts and judges the same cell).
- [ ] Ask the injector for planted bugs and canary claims; seal the manifest.
- [ ] Restore harnesses and test builds; pin gate scripts by hash.

## During the round
- [ ] Cells work in isolation; no shared scratchpad.
- [ ] Every candidate is logged at submission (findings format) with cell, cost and evidence level.
- [ ] Contested or high-severity candidates go to court; clear E3 reproductions go straight to the gate.

## After the round
- [ ] Gate verdicts and planted matches written to the findings log.
- [ ] `orch_metrics.py tournament findings.jsonl --archive archive.json` (red scores, blue court accuracy).
- [ ] Blue writes or updates invariants; each one is tested against every hall-of-fame reproducer.
- [ ] Publish to all cells: the archive, killed claims, new invariants and a digest of under-explored cells. Do not publish open hypotheses.
- [ ] Weekly: `summary`, `correlation`, `recapture`, `partition` and `skills` from `redteam-eval`; rotate families; retire planted bugs that every run finds.
- [ ] Confirmed real bugs go to coordinated disclosure; hunts and PoCs stay in the private overlay.
