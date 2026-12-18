# compartment/ — compartment model, CBSS and the labelled boundary corpus

This module turns the compartment model (research note *A compartment model for sandbox, VM and enclave
vulnerabilities*) into machine-usable knowledge: a taxonomy file, a labelled corpus of public advisories, and
exports for each way of teaching a model — skills, retrieval (RAG / graph RAG), fine-tuning (LoRA, RAFT) and
evaluation. Public sources only.

```
compartment/
  SKILL.md                      agent-facing sub-skill (classify, score, retrieve, hunt, contribute)
  taxonomy/compartment_model.yaml   categories, 3 archetypes, TEE forms and facets, violations, channels, 33 classes, structural rules R1-R5, CBSS v0.2
  corpus/pilot_corpus.jsonl     772 labelled public records (silver) + corpus_card.md
  labels/                       labelling_guide.md, review sample, reviewer labels, curated overrides,
                                gold_labels.jsonl (after adjudication), llm_*/jury labels (generated)
  exports/rag/                  chunks.jsonl (1,114 chunks), graph_nodes.jsonl, graph_edges.jsonl
  exports/sft/silver/           train/dev/test/holdout_family + raft_train (pipeline testing only)
  exports/sft/gold/             appears once gold labels exist
  exports/eval/                 seed_eval.jsonl, tasks.json
  reports/                      PILOT_REPORT.md, agreement, stats, rule baseline
  scripts/                      harvest, build_corpus, prelabel, llm_label, agreement, stats, export,
                                search, eval_harness, ckb (CLI), cbss (scorer), pilot_report
  cache/                        harvested full text (git-ignored, never redistributed)
```

## Pipeline
```bash
cd compartment
python scripts/harvest.py all            # network: Xen, GitHub advisories (GITHUB_TOKEN), CVE List + CISA ADP
                                         # (~/data/cvelistV5), KEV, EPSS, Linux kernel CNA, Kubernetes feed,
                                         # TrustZone TEE dataset, open cloud vulnerability DB
python scripts/build_corpus.py           # normalise + rule pre-labels + overrides + duplicates
python scripts/llm_label.py --models m1,m2,m3 --select low-confidence    # jury labels (OpenAI-compatible endpoint)
python scripts/agreement.py corpus/pilot_corpus.jsonl labels/<rater>_labels.jsonl
python scripts/export.py                 # chunks, graph, SFT/RAFT, eval set
python scripts/stats.py corpus/pilot_corpus.jsonl --evidence-only
python scripts/pilot_report.py
```
Standard library plus PyYAML. The labeller talks to any OpenAI-compatible server (vLLM, SGLang, llama.cpp,
Ollama, or a hosted open-weight model), so the open-model shortlist can be compared directly.

## Using each export

| Goal | Use | Notes |
|---|---|---|
| Agent always applies the model correctly | `SKILL.md` + `taxonomy/compartment_model.yaml` in context | about 3k tokens; versioned with the code |
| Agent recalls analogous public bugs and papers | `exports/rag/chunks.jsonl` with `scripts/search.py` (BM25) plus an embedding index, fused with `rrf()` | filter on `meta.type`, `arc`, `family`, `cls`, `tier`, `label_status` |
| Questions that span the whole corpus ("which classes dominate Shield targets?") | `graph_nodes/edges.jsonl` in a graph store or GraphRAG-style community summaries | archetype → family → record → class → violation/channel |
| Consistent cheap labelling at volume | LoRA on `exports/sft/gold/` (RAFT variant: `raft_train.jsonl`) | only after gold labels exist; silver files test the pipeline |
| Compare approaches for the paper | `scripts/eval_harness.py exports/eval/seed_eval.jsonl run1.jsonl run2.jsonl ...` | same gold, same split for every run |

Splits: `train` (< 2023), `dev` (2023), `test` (≥ 2024) by publication date, plus `holdout_family` (the whole
TEE category: every enclave, secure-world, confidential-VM and coprocessor record) to test whether labelling transfers to compartment types the model did
not see in training.

Example LoRA run with Hugging Face TRL (illustrative; check flags against your TRL version):
```bash
trl sft --model_name_or_path <open-model> --dataset_name exports/sft/gold --use_peft --lora_r 16 \
        --lora_alpha 32 --num_train_epochs 3 --output_dir runs/ckb-lora
```

## Rules for this module
- Silver labels never feed final training runs or paper statistics; gold labels do.
- Report per compartment group with confidence intervals; never pool across sources with different CNA
  policies without a denominator.
- Keep internal findings out of `corpus/`, `labels/` and every export; they belong in the private overlay.
