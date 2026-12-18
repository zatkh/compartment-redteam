# What each field contributes

Eighteen fields have studied how to combine and coordinate independent problem solvers. This table
shows the question each answers for a red team, the result we use, and where to read more
(`litq.py show <id>`, or `litq.py list --topic <topic>` for the whole field).

| Field | The question it answers for us | Main result we use | Key works |
|---|---|---|---|
| Cooperative game theory | How much did each agent, model or skill contribute? Which subgroups should form? | Shapley credit is exact and cheap when value is "distinct confirmed bugs"; coalition formation covers a task's required skills | `shapley-1953`, `shehory-kraus-1998`, `sandholm-1999`, `agentshap-2025` |
| Combinatorial optimisation | Which set of agents to field under a budget? | Coverage has diminishing returns, so cost-aware greedy selection is near-optimal (at least 1 - 1/e) | `nemhauser-1978`, `khuller-1999`, `harshaw-2019` |
| Team formation and task allocation | Who works on what, with which hand-offs? | Our problem is the hard (multi-agent, time-extended) class; use greedy or auction heuristics; assign models to roles optimally from a fit matrix | `gerkey-mataric-2004`, `kuhn-1955`, `cbba-2009`, `kleinberg-raghu-2015` |
| Social choice and aggregation | How should critics vote, and how many are worth having? | Log-odds weighted majority; correlated critics are worth at most 1/r; polyarchy for discovery, hierarchy for acceptance | `nitzan-paroush-1982`, `ladha-1992`, `clemen-winkler-1985`, `sah-stiglitz-1986` |
| Ensemble and portfolio theory | Does diversity help, and what kind? | Diversify by low covariance of misses, not by headcount; diversity is a trade-off, not a goal; heavy-tailed searches favour restarts and portfolios | `markowitz-1952`, `wood-2023`, `brown-kuncheva-2010`, `gomes-selman-2001` |
| Contest theory | How many competing subgroups, and how to score them? | Two strong contestants for deep problems, many for uncertain ones; LLM agents do not respond to incentives, so only selection effects transfer | `fullerton-mcafee-1999`, `terwiesch-xu-2008`, `boudreau-2011` |
| Search theory and security games | Where to spend hunting effort? | Equalise marginal yield across cells (prior x detectability); lower priors after dry runs; stop by species counts | `koopman-1957`, `stone-1975`, `stads-2018`, `kiekintveld-2009` |
| Bandits and routing | Which configuration or model to run today, under a budget? | Warm-started contextual bandits, cascades that escalate on near misses, tree search over model x action | `pilot-2025`, `cascade-routing-2024`, `ab-mcts-2025`, `seq-halving-2013` |
| Multi-agent learning and co-evolution | How to keep competing populations productive? | Hall of fame, Pareto archives, dominance promotion, clone-robust rankings (Nash averaging), success kept in a band | `rosin-belew-1997`, `ipca-2004`, `nash-averaging-2018`, `alphastar-2019`, `virulence-2004` |
| Quality-diversity and ensemble fuzzing | How to keep search broad and share results? | Archive by behaviour cell; islands with limited migration; share short verified artefacts on a fixed period; reallocate by recent unique progress | `map-elites-2015`, `funsearch-2024`, `enfuzz-2019`, `autofz-2023`, `manysat-2009` |
| LLM agent-team methods | What actually moved results for LLM agents? | Curated knowledge and 1-3 skills per role beat bigger models and bigger teams; harness search with diagnostic feedback; parallel portfolios, not deliberation | `atlantis-2025`, `skillsbench-2026`, `agentflow-2026`, `cybergym-2025`, `econ-2025` |
| Organisation and network science | How connected should subgroups be? Who escalates to whom? | Semi-isolated cells for long, rugged searches (conditional); decentralise then reintegrate; escalation ladders; small teams disrupt, large teams develop | `march-1991`, `lazer-2007`, `fang-2010`, `mason-2012`, `siggelkow-2003`, `garicano-2000`, `wu-2019` |
| Social epistemology | How should effort be divided among competing approaches? | Transient diversity beats early consensus; the benefit of isolation appears only on hard problems with sparse evidence | `kitcher-1990`, `zollman-2010`, `rosenstock-2017`, `alexander-2015` |
| Group psychology | What goes wrong when agents talk? | Nominal groups beat interacting ones for generation; hidden profiles; conformity; authentic dissent beats assigned devil's advocacy | `diehl-1987`, `lu-2012`, `schweiger-1986`, `nemeth-2001`, `becker-2017` |
| Software reliability and inspection | Do independent versions fail independently? How to estimate what is left? | Coincident failures are the norm; perspective-based reading finds more; meetings filter false positives; capture-recapture needs four or more inspectors | `knight-1986`, `ron-2026`, `basili-1996`, `johnson-1998`, `briand-2000`, `bohme-2021` |
| Security economics | How do many independent hunters behave? | Each hunter finds a bounded number of bugs; rediscovery runs about 5.7-22% a year; hackers and testers find different things | `maillart-2017`, `ablon-2017`, `herr-2017`, `finifter-2013`, `votipka-2018` |
| Ecology and collective behaviour | Is a team gain complementarity or just its best member? How to allocate work without a boss? | Selection vs complementarity partition; niche partitioning; response-threshold task allocation; quorum decisions need independence | `loreau-2001`, `cardinale-2006`, `macarthur-1958`, `bonabeau-1996`, `list-2009` |
| Intelligence analysis and red-team doctrine | How should a red team argue and be overseen? | Analysis of competing hypotheses (weak controlled support); independent writing before sharing; seniors speak last; a one-sided red team confirms its starting view | `heuer-1999`, `dhami-2019`, `teamb-1976`, `ukmod-2021`, `ufmcs-2019` |

## What transfers to LLM agents and what does not
| Result | Transfers? | Why |
|---|---|---|
| Coverage submodularity, greedy guarantees, Shapley credit | Yes | Pure maths on the objective; needs isolation until submission and a gate deciding each report |
| Jury theorems, log-odds weights, effective panel size | Partly | Need critics better than chance on the bug class and measured error correlation; LLM critics of one family correlate |
| Contest incentive results (prize design, effort) | No | LLM agents do not choose effort strategically |
| Contest selection results (number of entrants, best-of-N) | Yes | Parallel attempts and selection by a gate work the same way |
| Search theory (water-filling, posterior priors) | Partly | Needs calibrated priors and stable detection rates; hypervisor and TEE priors are poorly calibrated |
| Co-evolution pathologies and fixes (archives, dominance, Nash averaging) | Yes | Observed in populations of programs, the closest analogue to agent populations |
| Network topology (semi-isolated cells) | Conditional | Simulations favour partial connectivity; a human experiment did not; archives that reload an agent's own best answer remove one benefit of intermittent contact |
| Group psychology (nominal groups, conformity, hidden profiles) | Mostly | LLMs conform measurably (23-47%); hidden profiles among LLM agents are barely studied |
| Software reliability (coincident failures, inspection) | Yes | Replicated with coding agents from 23 models (`ron-2026`, a preprint) |
| Ecology (selection vs complementarity) | Yes | A statistical partition; applies to any mixture |
| Ground-truth-free scoring (peer prediction, truth serum) | Triage only | Assumes Bayesian agents with common priors |
| Collective intelligence as a team trait | No | Reported effect sizes shrank on correction and reanalysis; choose by measured marginal contribution |
