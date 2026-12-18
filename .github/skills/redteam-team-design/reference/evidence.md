# Evidence behind the team-design rules

Numbers are as reported by each source. For a full entry with its link and caveats, run
`litq.py show <id>` in the orchestration-research skill.

| Rule | Work id | Reported result | Caveat |
|---|---|---|---|
| Fan out only where the work decomposes | scaling-agents-2025 | +80.8% on decomposable finance tasks; −39% to −70% on sequential planning. Error amplification 17.2× with independent agents vs 4.4× centralised | A figure caption claims +31% for one mixed team, but the v3 main text and Table 12 show centralised mixed teams 12.6 points below the strong team on average |
| Equal-budget single agent | tran-kiela-2026 | A single agent matches or beats multi-agent setups on multi-hop reasoning at equal thinking budget | Multi-hop QA only |
| One model playing every role | oneflow-2026 | Matches multi-agent workflows built from one model, at lower cost | Cannot stand in for genuinely different models |
| Roles, not model types | x-mas-2025 | On AIME-2024 one framework scored 0% reasoner-only, 20% instruction-only and 50% mixed; another 40% reasoner-only and 63.3% mixed; the authors' prototype 70.0% vs 23.3% for the best homogeneous team | An 8,192-token cap may explain the reasoner-only 0% |
| Equal strength | d-cipher-2025 | Strong planner with a small same-vendor executor: 13.0% vs 19.0% on NYU CTF Bench | Cross-vendor mixes not tested |
| Mixing in weaker models | self-moa-2025 | Repeated sampling of the best single model beat a six-model mix: 65.7 vs 59.1 on AlpacaEval 2.0, +3.8% on average elsewhere | Mixing can still help when models are equally strong and different |
| Correlated errors | correlated-errors-2025 | Two wrong models give the same answer about 60% of the time (chance is 1/3); stronger models are more correlated | Multiple-choice data |
| Cross-vendor alloy | xbow-alloy-2025 | Two alloy agents 68.8% vs two agents of the best single model 57.5% (a challenge counts if either solves it); same-vendor alloys did no better than average | Vendor blog, proprietary benchmark |
| Breadth of runs | cloudflare-audit-2026 | One run finds about half of what several runs find; discovery and validation use different models | No recall figure; the cross-model split is not ablated |
| Voting vs debate | debate-or-vote-2025 | Majority voting accounts for most of the debate gain | Small open models, closed-form QA |
| Debate with an information gap | debate-khan-2024 | 76% vs 48% for non-expert judges | Reading comprehension |
| Verification step | mast-2025 | Failure rates 41–86.7% across 7 frameworks; adding verification to one framework gave +15.6% | Traces labelled by an LLM |
| Hierarchy for exploitation | hptsa-2024 | 4.3× pass@1 over a single agent; removing the hierarchy cut pass@5 6× | n = 14 web bugs |
| Abstraction layer | incalmo-2025 | 37/40 vs 3/40 environments | Gain is from the action layer, not agent count |
| Formal grounding | specular-2026 | 249 bugs in 48 projects; on five systems 62 bugs vs 2 for a plain coding agent and 3 for one given TLA+ tools; small / medium / large model of one vendor: 0 / 10 / 62 | Only 14 systems ran the latest version; concurrent and distributed code |
| Tool-grounded detection | iris-2025 | 55 vs 27 of 120 Java vulnerabilities (CodeQL alone) | Java only |
| Validator agent | repoaudit-2025 | 78.43% precision; 185 new bugs | Memory-safety and null-pointer classes |
| Mixed vendors in practice | aixcc-sok-2026 | Every finalist's patcher used ≥ 2 vendors; no vendor ablation published; stability explained most of the score gap | Synthetic challenge bugs |
