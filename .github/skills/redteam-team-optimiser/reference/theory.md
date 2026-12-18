# Theory of the red-team composition problem

What game theory, combinatorial optimisation, social choice, search theory, portfolio theory and
co-evolution say about choosing agents (model x skills x role x view x budget) and running them.
Every result cites a record in `orchestration-research` (`litq.py show <id>`). *Derived* means the
result follows from the cited maths under the stated assumptions; it is not a measurement on bug hunting.

## 1. The model
- A **configuration** is a = (base model, skill set, role, information view, budget).
- A **deployment** is a set of configurations T plus a protocol: who talks to whom, who sees what, the
  acceptance rule (PoC builder, gate, jury) and the schedule.
- **Targets** are trust-boundary cells c = layer x interface x violated assumption (the
  `sandbox-vuln-kb` taxonomy), each with a prior p_c of holding a findable bug and a severity weight w_c.
- **Objective:** maximise J(T, B), the expected severity-weighted number of *distinct confirmed* (E3)
  bugs at budget B, or the net value L x J - cost. Read "bugs per unit cost" as the slope of
  B -> J*(B) and stop spending where the slope falls below what a bug is worth to you.

## 2. Results and what they mean for the team
| # | Result | Assumes | Design consequence | Tool | Sources |
|---|---|---|---|---|---|
| P1 | *Derived:* with hunters isolated until they submit and the gate deciding each report, J(T) = sum over bugs of w_u x P(some member finds and confirms u). That is a weighted coverage function, so it has diminishing returns (submodular) **whatever the correlation between agents**; independence only gives the closed form 1 - prod(1 - q_a,u) | Isolation before submission; per-report acceptance | Greedy team building reaches at least 1 - 1/e of the optimum and no polynomial method does better in general; with costs use cost-ratio greedy with partial enumeration; for value minus cost use distorted greedy; with role quotas use matroid-constrained greedy | `compose`; `orch_metrics.py select` | `nemhauser-1978`, `khuller-1999`, `sviridenko-2004`, `harshaw-2019`, `calinescu-2011` |
| P2 | *Derived:* under P1 with additive costs, J(T)/cost(T) is never above the best single member's ratio (submodularity gives J(T) <= sum of J({a})) | P1 + additive costs | A team never wins on bugs per dollar alone. It must win on total bugs at the budget, on complementarity inside pipelines, or because each configuration's yield flattens. This is why budget-matched single agents keep matching teams | `compose` (best-single table, budget curve) | `harshaw-2019`, `tran-kiela-2026`, `oneflow-2026`, `monkeys-2024` |
| P3 | Diminishing returns break when roles complement each other (a lead is worthless without a PoC builder and a verifier) or when agents read each other's work (herding lowers value; a shared strategy digest raised it in one study) | Pipelines; shared context | Make the **pipeline** the unit of selection; build each to cover a cell's skills (coalition formation); assign pipelines to bundles of cells as set partitioning, exact only for small pools | lint T12-T13; `compose` over pipelines | `shehory-kraus-1998`, `michalak-2016`, `sandholm-2002`, `lorenz-2011`, `g-ctr-2026` |
| P4 | Effort spread: with yield w p (1 - e^(-alpha x)) per cell, the optimum equalises marginal yield across funded cells ("water-filling"); after effort x with no find the prior falls by Bayes | Exponential detection; stable rates within a round | Seed priors from the knowledge base; lower them after dry runs; probe-then-focus and successive halving are online versions | `orch_metrics.py allocate` | `koopman-1957`, `stone-1975`, `autofz-2023`, `seq-halving-2013` |
| P5 | Acceptance: the best yes/no rule for critics of known reliability weights each by ln(p/(1-p)); n critics with common error correlation r are worth n/(1+(n-1)r), at most 1/r; critics right less than half the time make majority decisions worse as n grows | Binary decisions; equal variances for the n_eff formula | Small panels; weights from measured precision; order the queue by weighted votes but never accept or reject on votes alone | `jury`; `orch_metrics.py panel`; lint T04, T20 | `nitzan-paroush-1982`, `clemen-winkler-1985`, `ladha-1992`, `boland-1989`, `more-calls-2024` |
| P6 | *Derived:* in a coverage game the exact Shapley value gives each finder of bug u the share w_u / (number of finders); Banzhaf gives 2^-(k-1) to each of k duplicates | Value = distinct confirmed bugs | Exact, linear-time credit; Monte Carlo Shapley only when value has synergies beyond coverage | `orch_metrics.py credit`; monitor M09 | `shapley-1953`, `castro-2009`, `sqddpg-2020`, `agentshap-2025` |
| P7 | Repeated attempts: each problem's failure rate falls exponentially in the number of attempts, but a heavy left tail of per-problem success rates makes aggregate recall grow only like a power law | Attempts independent given the bug | Model per-bug detection as Beta(q, rho); repeat one configuration until the next attempt's gain per cost drops below an alternative's, then diversify | `attempts` | `monkeys-2024`, `monkeys-power-2025` |
| P8 | Polyarchies (any member can accept) accept more bad projects; hierarchies (every level must accept) reject more good ones | Independent screens | Lenient discovery (any hunter escalates), strict acceptance (execution-backed gate plus an independent judge) | lint T04-T06 | `sah-stiglitz-1986`, `garicano-2000` |
| P9 | Choosing members by average score fails when the team's value is its best member's result | Best-of objective | Rank hunters by best-of-k on hard planted bugs; confirm by leave-one-out | `orch_metrics.py select` | `kleinberg-raghu-2015` |
| P10 | Evaluating agents against each other is a game: Nash averaging (maximum-entropy Nash equilibrium of the antisymmetric win matrix) is invariant to adding copies; Bradley-Terry and Elo ratings are transitive and can be inflated by clones; in the double-oracle view a new strategy helps only if its best-response payoff beats the current value | Win rates measured on comparable targets | Rank by Nash averaging; add a configuration only if it beats the game value; retire configurations outside the support | `metagame`; monitor M01, M07 | `nash-averaging-2018`, `psro-2017`, `bradley-terry-1952`, `elo-1978` |
| P11 | Contests: two strong entrants are best when ability matters most; more entrants pay when outcomes are uncertain | Strategic effort (fails for LLMs, see A1) | Only the selection effect transfers: about two strong cells on deep targets, more cheap diverse cells on uncertain ones | lint T21 | `fullerton-mcafee-1999`, `terwiesch-xu-2008` |

## 3. Formulas the tools use
- **Miss function (repeats).** Per-bug detection probability Q ~ Beta(alpha, beta) with mean q and
  intra-class correlation rho: alpha = q(1/rho - 1), beta = (1 - q)(1/rho - 1). After k independent
  attempts, P(miss) = E[(1 - Q)^k] = prod_{j=0}^{k-1} (beta + j) / (alpha + beta + j); rho -> 0 gives
  (1 - q)^k. Fit from planted bugs by the method of moments: q = sum h / sum R,
  rho = (var(h_b/R_b) / (q(1 - q)) - 1/R) / (1 - 1/R), R the harmonic mean of the trials per bug.
- **Composition objective.** J(k) = sum_c w_c p_c (1 - prod_a M_{a,c}(k_a)), with k_a copies of
  configuration a. J is monotone and DR-submodular in k, so the copy-expanded set function is submodular.
  Guarantees under a budget alone: the best of the greedy variants is at least (1 - 1/e)/2 of the optimum
  (`khuller-1999`, bound unverified in the source); greedy completion of every three-item seed reaches
  1 - 1/e (`sviridenko-2004`). With quotas the result is a heuristic.
- **Net value.** For L x J - cost use distorted greedy (`harshaw-2019`).
- **Panel accuracy.** With per-critic accuracy p and error correlation r, the number of correct votes is
  beta-binomial with alpha = p(1/r - 1), beta = (1 - p)(1/r - 1); majority accuracy = P(X > n/2) for
  odd n. Effective panel size n_eff = n / (1 + (n - 1) r) <= 1/r. Optimal weights for independent
  critics: ln(p_i / (1 - p_i)) (`nitzan-paroush-1982`).
- **Effort allocation.** x_c = max(0, ln(w_c p_c alpha_c / lambda) / alpha_c), with lambda set so the
  allocations sum to the budget. After effort x without a find, p <- p e^(-alpha x) / (1 - p + p e^(-alpha x))
  (`koopman-1957`, `stone-1975`).
- **Credit.** Shapley share of agent a = sum over bugs u it found of w_u / |finders(u)|; Banzhaf share =
  w_u 2^-(|finders(u)| - 1) (`shapley-1953`).
- **Red-vs-blue meta-game.** Payoff A = red success rate. Red maximises min over blue of x'Ay; solved as
  a linear programme. The value v, both equilibrium mixtures and the exploitability of any current mix
  follow. A new red configuration is worth adding if its payoff against blue's equilibrium mix exceeds v
  (`psro-2017`).
- **Symmetric evaluation.** From the win matrix W, A = (W - W^T)/2. Nash averaging takes the
  maximum-entropy p with (A^T p)_j >= 0 for all j; each player's rating is (A p)_i, which is 0 on the
  support and negative off it (`nash-averaging-2018`). Bradley-Terry: P(i beats j) = pi_i / (pi_i + pi_j),
  fitted by minorise-maximise updates (`bradley-terry-1952`). Low Kendall tau between the two rankings, or
  many cyclic triples, flags cycling or clone inflation (`ciao-1995`).
- **Regret matching** is the fallback solver for large games: play each strategy in proportion to its
  positive accumulated regret; time-averaged play approaches equilibrium (`hart-mascolell-2000`).

## 4. Assumptions to watch
- **A1.** LLM agents do not choose effort strategically, so contest *incentive* results do not transfer;
  contest *selection* results do.
- **A2.** Isolation before submission is needed for P1 and for any jury-theorem gain. Debate, shared
  scratchpads and planner-hunter coupling break it.
- **A3.** Detection rates are stable within a round. If targets are patched or agents adapt, use
  non-stochastic bandits and re-estimate.
- **A4.** "Confirmed" means a clean-VM reproduction by the gate, which is close to an oracle.
- **A5.** Costs add up (no shared-cache discounts).
- **A6.** Species-richness stopping rules need a stable discovery process.

## 5. Known gaps
- No theory covers agents that read each other mid-task; every result above assumes isolation or a
  fixed protocol.
- Sharing a computed strategy digest helped in one small study (`g-ctr-2026`) while sharing opinions
  destroys diversity (`lorenz-2011`). Share verified state, not hypotheses, and test it.
- "Diversity beats ability" is disputed (`hong-page-2004`, `thompson-2014`); require comparable strength.
- Confirmed bugs are rare and delayed, so bandits learn slowly; use planted bugs and cheap proxies and
  re-check the proxies against confirmed outcomes.
- Verifier capacity is the real bottleneck when generation is lenient; no reviewed work treats the
  acceptance queue formally.
- `reference/experiments.md` turns these gaps into planted-bug experiments.
