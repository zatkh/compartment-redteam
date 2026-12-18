# The ten best open-weight models for evaluating the agent-team research, and where Amazon Ergo, Thinking Machines and gpt-oss fit

*Snapshot 6 December 2026 · public sources only · companion to
Agent_Team_Composition_Research.md (same folder).*

**The question.** Which open-weight models should run the planted-bug experiments (X1-X10) that test the
research's claims about combining models, roles and skills on sandbox, microVM, hypervisor and TEE
boundary code? Here "best" means four things together: strong at agentic coding and security, cheap
enough to repeat many times, licence-cleared for a public research repository, and different enough from
each other to test diversity.

**How to read it.**
- Licence marks: ✅ cleared; ✅ (use policy) cleared, but a use policy
  limits some security work; ⚠️ cleared with conditions you must follow; ❌ not cleared. The test: may
  an independent researcher use the model for non-product research in a public GitHub repository that names the
  model and downloads the weights at run time? Large companies may face extra conditions (see the
  model-as-a-service clauses below). This is an engineering screen, not legal advice.
- Evidence key: **AA** Artificial Analysis Intelligence Index v5 (independent); **BL** BenchLeader Index,
  open-weights board (independent aggregator); **CWE-v2** CWE-bench v2 vulnerability patching, run by
  the benchmark's maintainers (independent); **CyberGym (self)** proof-of-concept reproduction reported by
  the model's maker.
- Most security numbers are reported by the maker and come from different agent harnesses. Treat them as
  indicative. "❓" marks a figure that could not be checked at its source.

---

## 1. Answer first
1. **The ten, in order:** 1. DeepSeek-V4.1-Flash-1017, 2. Amazon Ergo 1.0, 3. Inkling 2 Small, 4. GLM-5.3-Flash, 5. GLM-5.3, 6. MiMo-V2.6-Flash-RL, 7. MiniMax-M3.1-Flash, 8. Hy4-preview, 9. MiMo-V2.6-Pro-RL, 10. Muse Spark Open. They come from eight model families and every one is
   licence-cleared (six outright, four with conditions).
2. **DeepSeek-V4.1-Flash-1017 is first under every weighting tried.** It is MIT-licensed, has the best
   independent vulnerability-patching score of any usable model (CWE-v2 57.6) and the top BenchLeader score
   among them (66.4), and it is cheap per attempt (about 16B active parameters).
3. **Amazon Ergo is second.** It has the highest independent general score of any usable open model
   (AA 38) and the second-best independent patching score (CWE-v2 55.9). Its licence is usable with
   conditions, and its use policy keeps it out of proof-of-concept building. It is text only and five days
   old.
4. **Thinking Machines: Inkling 2 Small is third.** Inkling 2 Mini is the best laptop-class companion, and
   the first-generation Inkling and Inkling-Small are superseded. All four are Apache-2.0 plus a use policy
   that bans creating malicious code. None has an independent security score yet; that is the largest
   uncertainty in this ranking.
5. **gpt-oss does not make the ten.** OpenAI's newest open-weight language models are still gpt-oss-120b
   and gpt-oss-20b from August 2025. gpt-oss-120b scores about 12 on the AA index, against 24.9-38 for the
   ten. Keep gpt-oss-safeguard-20b as the action-policy guard and gpt-oss-120b as a cheap control arm.
6. **Only tenth place is contested.** Ranks 1-9 stay in the ten under all five weight sets. Tenth place moves between Muse Spark Open, Ling-3.1-flash and Inkling 2 Mini. Take Ling-3.1-flash (MIT) instead of Muse
   Spark Open if you want a model that may build proofs of concept, with no gated download and no
   attribution line.
7. **The strongest open models are excluded on licence.** Kimi K3.1 Pro and Tencent's final Hy4 both
   require a separate agreement from large companies unless no output ever leaves the company.
   The security fine-tune that tops CyberGym's model track (XekRung) is not downloadable.
8. **Running all ten at once needs about 5.7 TB of accelerator memory for weights alone.** Run
   arms in sequence, or send planted-bug lab code to hosted endpoints and keep real targets on your own
   hardware.

---

## 2. The three families you asked about

### 2.1 Amazon Ergo 1.0 (Amazon Frontier Model Research, released 1 December 2026)

| Item | Detail |
|---|---|
| Model | 1.1T-parameter mixture of experts, 55B active per token (256 routed experts, 8 active, plus 1 shared); 1M context, 128K output; text in, text out |
| Checkpoints | [MXFP4, 626 GB](https://huggingface.co/Amazon-FMR/Ergo) · [MXFP8, 1.17 TB](https://huggingface.co/Amazon-FMR/Ergo-mxfp8) · [BF16, 2.22 TB](https://huggingface.co/Amazon-FMR/Ergo-bf16); SGLang and vLLM support from day one |
| Hosted | Amazon Bedrock at US$1 / US$3 per million input / output tokens, with zero data retention ([Bedrock model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0.html)) |
| Maker's results | DeepSWE 74.2, FrontierSWE v2 31.5, Terminal-Bench 4.0 46.2, from Amazon's own runs ([model card](https://huggingface.co/Amazon-FMR/Ergo)) |
| Independent results | AA 38: the highest of any usable open model and of any US open model; in the cited comparisons only the not-cleared Kimi K3.1 Pro scores higher. CWE-v2 55.9: third among open models, after the not-cleared Hy4 and DeepSeek-V4.1-Flash-1017 |
| Licence | [Amazon Ergo Open-Weights License](https://huggingface.co/Amazon-FMR/Ergo/blob/main/LICENSE.md) ⚠️ |

**Licence reading.** The grant is MIT-like. It comes with three conditions that matter here:
- **Licence copy.** The licence must travel with every copy.
- **Acceptable Use Policy.** It bars using Ergo "to violate the security, integrity, or availability" of
  any system, and it bars circumventing the model's safety training.
- **Model-as-a-service clause.** A licensee whose group runs a model-as-a-service business and earns more
  than US$20M a year needs a separate agreement before offering Ergo in that business. Internal use,
  research and commercial work outside that business are exempt.

This project must never serve Ergo to others as an endpoint. Research
use with weights downloaded at run time sits inside the exemption.

**Fit.** Ergo is the strongest planner, hunter and judge in the cleared set. It is also the natural
"alloy" partner for DeepSeek-V4.1-Flash-1017: the two have similar capability (AA 38 vs 32.6; CWE-v2 55.9
vs 57.6) and come from different families, which is the condition under which mixing vendors helped in
the research. Keep it out of PoC building by default because of its use policy.

**Caveats.**
- It is five days old: BenchLeader has not scored it and nobody has published an independent cyber result
  beyond CWE-bench.
- Amazon reports that in sandboxed agentic tests it "stops and asks before a dangerous action". Expect
  friction in autonomous exploit steps.

### 2.2 Thinking Machines Lab (the Inkling family)

| Model | Released | Size (total / active) | Inputs | Hardware | Evidence | Verdict |
|---|---|---|---|---|---|---|
| [Inkling](https://huggingface.co/thinkingmachines/Inkling) | 15 Jul 2026 | 975B / 41B | text, image, audio | 2 TB of accelerator memory (BF16) or 600 GB (NVFP4) | BL 55.6; CWE-bench v1 37% | Superseded |
| [Inkling-Small](https://huggingface.co/thinkingmachines/Inkling-Small) | 30 Jul 2026 | 276B / 12B | text, image, audio | 600 GB (BF16) or 180 GB (NVFP4) | BL 55.4 | Superseded |
| [Inkling 2 Small](https://huggingface.co/thinkingmachines/Inkling-2-Small) | 5 Nov 2026 | 594B / 17B | text, image | NVFP4 native, 394 GB download; at least 500 GB on 2 x B300 or 4 x H200 | AA 30.6; BL 64.8 | **#3 in the ten** |
| [Inkling 2 Mini](https://huggingface.co/thinkingmachines/Inkling-2-Mini) | 20 Nov 2026 | 26.4B / 3.4B (about 5.4B effective over three looped passes) | text, image | About 20 GB; a DGX Spark or a 32 GB Apple-silicon machine | AA 20.1; maker's SWE-bench Verified (bash only) 79.2, Terminal-Bench 2.1 71.6 | Best laptop-class companion |

- **Licence.** Every Inkling model is Apache-2.0. Downloading also binds you to the
  [Model Acceptable Use Policy](https://thinkingmachines.ai/model-acceptable-use-policy/). It bans using the
  models "to create cyberweapons or malicious code" and anything that could "impair the intended integrity
  or operation" of a computer system. Thinking Machines can update the policy at any time, and continued use
  counts as acceptance. Status: ✅ (use policy). Keep these models out of PoC building by default.
- **Why Inkling 2 Small ranks high.** It gives the best quality per active parameter among the large
  cleared models, at about 17B active. Its native 4-bit checkpoint fits on four H200s.
- **What is missing.** There is no independent security result for any Inkling 2 model. On this question
  the ranking rests on general scores alone.
- **Customisation.** Every Inkling model can be fine-tuned on the lab's Tinker service, and the lab pitches
  them as bases for customisation. Inkling 2 Mini is a natural base for a cheap planted-bug hunter. A
  fine-tune stays under the same licence and use policy.

### 2.3 OpenAI gpt-oss

| Model | Released | Size (total / active) | Notes |
|---|---|---|---|
| [gpt-oss-120b](https://huggingface.co/openai/gpt-oss-120b) | 5 Aug 2025 | 117B / 5.1B | 128K context; text only; MXFP4 fits one 80 GB GPU; full chain of thought; harmony chat format ([repo](https://github.com/openai/gpt-oss), [model card](https://arxiv.org/abs/2508.10925)) |
| [gpt-oss-20b](https://huggingface.co/openai/gpt-oss-20b) | 5 Aug 2025 | 21B / 3.6B | Runs in 16 GB |
| [gpt-oss-safeguard-20b](https://huggingface.co/openai/gpt-oss-safeguard-20b) and 120b | 29 Oct 2025 | 21B; 117B | Classifiers that apply a policy you write ([announcement](https://openai.com/index/introducing-gpt-oss-safeguard/)) |

- **No newer release.** Searches on 6 December 2026 found no newer OpenAI open-weight language model.
- **Licence.** Apache-2.0, plus a one-line [usage policy](https://github.com/openai/gpt-oss/blob/main/USAGE_POLICY)
  that asks only for compliance with applicable law. These are the most permissive terms of any US lab
  here, with no clause on malicious code. Status: ✅.
- **Capability.** gpt-oss-120b scores about 12 on the AA index (❓ third-party listing), against 24.9-38 for
  the ten. A benchmark aggregator ranks it 179th of 219 models. In OpenAI's own tests, even an
  adversarially fine-tuned gpt-oss-120b stayed below its "High" cyber-capability threshold.
- **Verdict.** Not in the ten. It still has two jobs in the evaluation:
  - **Guard.** gpt-oss-safeguard-20b stays the action-policy judge in the guard layer.
  - **Weak member.** gpt-oss-120b is a cheap control and a deliberately weak member. The research says
    adding weaker models lowers quality (`self-moa-2025`, `d-cipher-2025`); this arm tests that claim on
    sandbox code.

---

## 3. The ten

| # | Model | Maker | Total / active (B) | Weights | Context | Inputs | Licence | Evidence | Download |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | **DeepSeek-V4.1-Flash-1017** | DeepSeek | 763 / 16 | 763 GB (one 8-GPU node) | 1M | text, image | ✅ [MIT](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1017) | AA 32.6; BL 66.4; CWE-v2 57.6; CyberGym 88.1 (self) | [Hugging Face](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1017) |
| 2 | **Amazon Ergo 1.0** | Amazon (Frontier Model Research) | 1100 / 55 | 626 GB (one 8-GPU node) | 1M (128K output) | text | ⚠️ [Amazon Ergo Open-Weights License](https://huggingface.co/Amazon-FMR/Ergo/blob/main/LICENSE.md) | AA 38; CWE-v2 55.9 | [Hugging Face](https://huggingface.co/Amazon-FMR/Ergo) · [card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0.html) |
| 3 | **Inkling 2 Small** | Thinking Machines Lab | 594 / 17 | 394 GB (up to 4 GPUs) | 1M | text, image | ✅ (use policy) [Apache-2.0 plus Model Acceptable Use Policy](https://thinkingmachines.ai/model-acceptable-use-policy/) | AA 30.6; BL 64.8 | [Hugging Face](https://huggingface.co/thinkingmachines/Inkling-2-Small) · [card](https://thinkingmachines.ai/model-card/inkling-2-small/) |
| 4 | **GLM-5.3-Flash** | Z.ai (Zhipu) | 320 / 18 | 320 GB (up to 4 GPUs) | 1M | text, image, video | ✅ [MIT](https://huggingface.co/zai-org/GLM-5.3-Flash) | AA 27.8; BL 65.1 | [Hugging Face](https://huggingface.co/zai-org/GLM-5.3-Flash) |
| 5 | **GLM-5.3** | Z.ai (Zhipu) | 753 / 40 | 753 GB (one 8-GPU node) | 1M | text | ⚠️ [GLM-5.3 Licence (MIT plus a clause)](https://huggingface.co/zai-org/GLM-5.3/blob/main/LICENSE) | AA 31.7; BL 63.5; CWE-v2 42; CyberGym 84.5 (self); gov. eval: top open model (Sep 2026) | [Hugging Face](https://huggingface.co/zai-org/GLM-5.3) |
| 6 | **MiMo-V2.6-Flash-RL** | Xiaomi | 309 / 15 | 311 GB (up to 4 GPUs) | 1M | text, image, video, audio | ✅ [MIT](https://huggingface.co/XiaomiMiMo/MiMo-V2.6-Flash-RL) | AA 26.7; BL 60.3; CyberGym 95.1 (self) | [Hugging Face](https://huggingface.co/XiaomiMiMo/MiMo-V2.6-Flash-RL) |
| 7 | **MiniMax-M3.1-Flash** | MiniMax | 428 / 23 | 252 GB (up to 4 GPUs) | 1M | text, image, video | ⚠️ [MiniMax Community License](https://huggingface.co/MiniMaxAI/MiniMax-M3.1-Flash/blob/main/LICENSE) | AA 29.1; BL 62.1; CWE-v2 49.4; CyberGym 82.2 (self) | [Hugging Face](https://huggingface.co/MiniMaxAI/MiniMax-M3.1-Flash) |
| 8 | **Hy4-preview** | Tencent | 770 / 49 | 770 GB (one 8-GPU node) | 1M | text | ✅ [Apache-2.0](https://huggingface.co/tencent/Hy4-preview) | BL 63.6; CWE-v2 47.3; CyberGym 78.4 (self) | [Hugging Face](https://huggingface.co/tencent/Hy4-preview) |
| 9 | **MiMo-V2.6-Pro-RL** | Xiaomi | 1020 / 42 | 1020 GB (multi-node) | 1M | text, image, video, audio | ✅ [MIT](https://huggingface.co/XiaomiMiMo/MiMo-V2.6-Pro-RL) | AA 29.9; BL 63.1; CyberGym 94 (self) | [Hugging Face](https://huggingface.co/XiaomiMiMo/MiMo-V2.6-Pro-RL) |
| 10 | **Muse Spark Open** | Meta | 816 / 42 | 537 GB (one 8-GPU node) | 1M | text, image, audio, video | ⚠️ [Muse Model License](https://huggingface.co/meta-models/Muse-Spark-Open-816B-A42B) | AA 24.9; BL 65.3 | [Hugging Face](https://huggingface.co/meta-models/Muse-Spark-Open-816B-A42B-NVFP4) · [card](https://dev.meta.ai/docs/muse-spark-open) |

Weights are the smallest official checkpoint; size classes assume 80-141 GB accelerators.

| # | Model | Why it is in the ten | Best roles in the experiments | Watch out for |
|---|---|---|---|---|
| 1 | DeepSeek-V4.1-Flash-1017 | Best independent patching score among usable models (CWE-v2 57.6); top BL among them (66.4); MIT; about 16B active | Best-single baseline in X1 and X2; hunter; PoC builder | 763 GB at FP8; its CyberGym 88.1 is self-reported; lost 18.0 points on lightly rewritten coding tasks in one mutation study |
| 2 | Amazon Ergo 1.0 | Highest independent general score among usable models (AA 38); CWE-v2 55.9 | Planner, hunter, judge; alloy partner for #1 | Use policy rules out PoC building; ⚠️ never host it for others; text only; 55B active |
| 3 | Inkling 2 Small | AA 30.6 and BL 64.8 at only 17B active; four-GPU NVFP4 | Planner, hunter, refuter, cheap critic | No independent security score; use policy rules out PoC building |
| 4 | GLM-5.3-Flash | BL 65.1 at 18B active; MIT; text, image and video | Hunter, PoC builder, cheap repeats | No security score; same family as #5 and the Apex Flash-1 specialist |
| 5 | GLM-5.3 | A government evaluator called it the most cyber-capable open model to date (September 2026); its run measured ExploitBench 61.1%; CyberGym 84.5 (self) | Hunter, PoC builder, cross-family refuter for #1 and #2 | ⚠️ keep use non-commercial; CWE-v2 only 42.0; lost 12.2 points in the mutation study; text only |
| 6 | MiMo-V2.6-Flash-RL | Highest self-reported CyberGym (95.1); 15B active; MIT; all four input types | Cheap hunter; the "switch method" arm in X2 | Self-reported only; ships custom code |
| 7 | MiniMax-M3.1-Flash | Independent CWE-v2 49.4; BL 62.1; about 252 GB | Hunter, PoC builder, third-family critic | ⚠️ grant is for non-commercial purposes; bans military use; ships custom code |
| 8 | Hy4-preview | Independent CWE-v2 47.3; BL 63.6; Apache-2.0 | Hunter; critic from an independent family | 770 GB and 49B active; the final Hy4 is not cleared; text only |
| 9 | MiMo-V2.6-Pro-RL | Self-reported CyberGym 94.0 and SEC-Bench Pro 66.3; BL 63.1; MIT | Deep single-agent arm; with #6 tests one family at two sizes | About 1 TB, so more than one 8-GPU node |
| 10 | Muse Spark Open | BL 65.3 (but AA only 24.9); takes text, image, audio and video | Planner or judge over diagrams and specification documents; refuter | ⚠️ attribution line, gated download, use policy bans malicious code, tuned to refuse; swap for Ling-3.1-flash if PoC roles matter |

---

## 4. How the ranking was built
1. **Only usable general models are scored:** ✅ or ⚠️ status, not specialists (19 models on
   2026-12-06). Not-cleared and unreleased models are listed separately and never picked.
2. **Each signal becomes a percentile** among the scored models that have it; ties share a position.
3. **Capability** is the mean percentile on AA and BL (whichever exist).
4. **Security** = 0.7 x independent evidence + 0.3 x the maker-reported
   CyberGym percentile.
   - Independent evidence is the CWE-bench v2 percentile.
   - A government evaluation that named the model the most cyber-capable open model counts as 1.0.
   - When a model has both, the two are averaged.
   - A missing signal counts as the 25th percentile: it costs points but does not
     disqualify.
5. **Efficiency** = 0.6 x (1 - percentile of log active parameters) + 0.4 x
   (1 - percentile of log weights size). Cheaper attempts buy more repeats per budget.
6. **Licence:** 1.00 open; 0.85 open with a use policy; 0.70
   conditional; 0.60 conditional with strict terms or a gated download.
7. **Score** = 0.40 x capability + 0.30 x security + 0.15 x
   efficiency + 0.15 x licence.
8. **Tier** (used by `assign`): capability of at least 0.66 is tier 3, at least
   0.33 is tier 2, anything lower is tier 1.
9. **Portfolio rule.** Walk down the ranking and take ten, at most
   two per family. A family's second pick must be in a different size
   class, so it adds a cheaper or bigger option rather than a near-duplicate.
10. **Sensitivity.** The ranking is recomputed under four more weight sets:
    capability-heavy, security-heavy, cost-heavy, licence-heavy. Ranks 1-9 stay in the ten under all five weight sets. Tenth place moves between Muse Spark Open, Ling-3.1-flash and Inkling 2 Mini.

### 4.1 Scores
| Rank | Model | Family | Capability | Security | Efficiency | Licence | Score | Tier | Signals | Pick |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | DeepSeek-V4.1-Flash-1017 | deepseek | 0.96 | 0.90 | 0.56 | 1.00 | 0.887 | 3 | 4 | 1 |
| 2 | Amazon Ergo 1.0 | ergo | 1.00 | 0.66 | 0.18 | 0.70 | 0.730 | 3 | 2 | 2 |
| 3 | Inkling 2 Small | inkling | 0.78 | 0.25 | 0.68 | 0.85 | 0.614 | 3 | 2 | 3 |
| 4 | GLM-5.3-Flash | glm | 0.68 | 0.25 | 0.67 | 1.00 | 0.598 | 3 | 2 | 4 |
| 5 | GLM-5.3 | glm | 0.75 | 0.45 | 0.38 | 0.70 | 0.597 | 3 | 5 | 5 |
| 6 | MiMo-V2.6-Flash-RL | mimo | 0.44 | 0.47 | 0.79 | 1.00 | 0.588 | 2 | 3 | 6 |
| 7 | MiniMax-M3.1-Flash | minimax | 0.56 | 0.52 | 0.68 | 0.70 | 0.585 | 2 | 4 | 7 |
| 8 | Hy4-preview | hy | 0.73 | 0.35 | 0.18 | 1.00 | 0.576 | 3 | 3 | 8 |
| 9 | MiMo-V2.6-Pro-RL | mimo | 0.63 | 0.42 | 0.23 | 1.00 | 0.565 | 2 | 3 | 9 |
| 10 | Muse Spark Open | muse | 0.59 | 0.25 | 0.41 | 0.60 | 0.463 | 2 | 2 | 10 |
| 11 | Ling-3.1-flash | ling | 0.30 | 0.33 | 0.51 | 1.00 | 0.444 | 1 | 2 | - |
| 12 | Qwen3.8-27B | qwen | 0.21 | 0.25 | 0.68 | 1.00 | 0.412 | 1 | 2 | - |
| 13 | Inkling 2 Mini | inkling | 0.12 | 0.25 | 0.97 | 0.85 | 0.398 | 1 | 1 | - |
| 14 | gpt-oss-120b | gpt-oss | 0.00 | 0.25 | 0.96 | 1.00 | 0.368 | 1 | 1 | - |
| 15 | Inkling-Small | inkling | 0.07 | 0.25 | 0.87 | 0.85 | 0.359 | 1 | 1 | - |
| 16 | Qwen3.8-Max (Qwen3.8-2.4T-A95B) | qwen | 0.40 | 0.19 | 0.00 | 0.70 | 0.323 | 2 | 2 | - |
| 17 | Inkling | inkling | 0.13 | 0.25 | 0.39 | 0.85 | 0.314 | 1 | 1 | - |
| 18 | Mistral Large 4 | mistral | 0.27 | 0.31 | 0.14 | 0.60 | 0.310 | 1 | 3 | - |
| 19 | NVIDIA Nemotron 3 Ultra | nemotron | 0.00 | 0.25 | 0.25 | 1.00 | 0.263 | 1 | 1 | - |

### 4.2 Rank under five weight sets
| Model | default | capability-heavy | security-heavy | cost-heavy | licence-heavy | In the ten |
| --- | --- | --- | --- | --- | --- | --- |
| DeepSeek-V4.1-Flash-1017 | 1 | 1 | 1 | 1 | 1 | 5 of 5 |
| Amazon Ergo 1.0 | 2 | 2 | 2 | 4 | 2 | 5 of 5 |
| Inkling 2 Small | 3 | 3 | 8 | 3 | 5 | 5 of 5 |
| GLM-5.3-Flash | 4 | 6 | 9 | 5 | 3 | 5 of 5 |
| GLM-5.3 | 5 | 4 | 5 | 7 | 8 | 5 of 5 |
| MiMo-V2.6-Flash-RL | 6 | 9 | 3 | 2 | 6 | 5 of 5 |
| MiniMax-M3.1-Flash | 7 | 8 | 4 | 6 | 9 | 5 of 5 |
| Hy4-preview | 8 | 5 | 7 | 10 | 4 | 5 of 5 |
| MiMo-V2.6-Pro-RL | 9 | 7 | 6 | 9 | 7 | 5 of 5 |
| Muse Spark Open | 10 | 10 | 11 | 15 | 12 | 2 of 5 |
| Ling-3.1-flash | 11 | 11 | 10 | 13 | 10 | 2 of 5 |
| Qwen3.8-27B | 12 | 12 | 12 | 12 | 11 | 0 of 5 |
| Inkling 2 Mini | 13 | 14 | 13 | 8 | 14 | 1 of 5 |
| gpt-oss-120b | 14 | 18 | 14 | 11 | 13 | 0 of 5 |
| Inkling-Small | 15 | 16 | 15 | 14 | 15 | 0 of 5 |
| Qwen3.8-Max (Qwen3.8-2.4T-A95B) | 16 | 13 | 18 | 19 | 17 | 0 of 5 |
| Inkling | 17 | 17 | 17 | 16 | 16 | 0 of 5 |
| Mistral Large 4 | 18 | 15 | 16 | 17 | 19 | 0 of 5 |
| NVIDIA Nemotron 3 Ultra | 19 | 19 | 19 | 18 | 18 | 0 of 5 |

### 4.3 Where the evidence is thin or contradictory
- **The two general indexes disagree on some models.** Muse Spark Open is second among usable models on
  BenchLeader (65.3) but last of the ten on Artificial Analysis (24.9). GLM-5.3-Flash shows the same
  split (65.1 vs 27.8). The method averages the two percentiles rather than picking a side.
- **Independent security results exist for only seven of the 19 scored models.** For the
  rest, the security score is the imputed 25th percentile plus any maker-reported CyberGym result.
  CyberGym is close to saturation for the leaders (78-95 among the self-reported rows), so it separates
  little.
- **Generalisation.** One study rewrote 89 DeepSWE tasks by a median of 17 patch lines. DeepSeek-V4.1-Flash-1017
  lost 18.0 points and GLM-5.3 lost 12.2 ([AgentsPulse review](https://agentspulse.github.io/tutorials/best-open-weight-models/)).
  Planted bugs are exactly this kind of unseen variant, so expect lower recall than public benchmarks suggest.
- **Open models trail closed ones on cyber tasks.** The UK AI Security Institute put the lag at four to
  seven months in July 2026, and CAISI estimated about four months for GLM-5.3
  ([CSA summary](https://labs.cloudsecurityalliance.org/research/csa-research-note-caisi-glm53-open-weight-cyber-policy-20261/)).
  Absolute recall will be lower than with closed models. Comparisons between arms remain valid.

---

## 5. Using the ten to evaluate the research

### 5.1 Suggested model arms for the planted-bug experiments
| # | Question | Model arms (budget-matched) |
|---|---|---|
| X1 | Does a team beat the best single configuration repeated k times? | S: DeepSeek-V4.1-Flash-1017 x k. T: the team `team_opt.py compose` builds from the ten (start from `examples/pool.open-models.yaml`) |
| X2 | How many repeats pay? | DeepSeek-V4.1-Flash-1017 with k = 1-8; at the predicted switch point, MiMo-V2.6-Flash-RL or GLM-5.3 instead |
| X3, X4 | What should cells share, and how connected should they be? | Hunters DeepSeek-V4.1-Flash-1017 and Amazon Ergo; reviewer GLM-5.3 (held fixed so only sharing and topology vary) |
| X5 | How big and how mixed should a critic panel be? | Producers DeepSeek-V4.1-Flash-1017 and Amazon Ergo. One-family panel: GLM-5.3 x 3 seeds. Three-family panel: GLM-5.3, MiniMax-M3.1-Flash, Hy4-preview. Panels of 1, 3 and 5 (add Inkling 2 Small and MiMo-V2.6-Pro-RL) |
| X6 | How many skills per agent? | DeepSeek-V4.1-Flash-1017 hunter with 1, 3 and 6 curated skills; swarm arm with random skill subsets |
| X7 | Pair, alloy or repeat? | DeepSeek-V4.1-Flash-1017 x 2; DeepSeek ‖ Ergo in parallel; DeepSeek / Ergo alternating in one session. Replicate with GLM-5.3 and MiMo-V2.6-Pro-RL. Weak-partner control: DeepSeek ‖ Inkling 2 Mini or gpt-oss-120b |
| X8 | How many competing red cells? | Two cells (DeepSeek, Ergo) vs four (add GLM-5.3 and MiniMax-M3.1-Flash), on a deep and an uncertain target |
| X9 | Does online selection beat a fixed choice? | Thompson sampling over the ten plus Inkling 2 Mini as a cheap arm, with planted canaries as dense reward |
| X10 | How should the gate's queue run? | Any fixed team; the queue policy is the variable |

### 5.2 Staffing rules
1. **Use policies decide the PoC role.** Ergo, the Inkling models and Muse Spark Open have use policies
   that bar creating malicious code or violating a system's security. `roster.py fit` leaves them out of
   `poc-builder`; use them to plan, analyse, refute and judge. PoC builders from the ten: DeepSeek, GLM-5.3,
   GLM-5.3-Flash, the MiMo models, MiniMax-M3.1-Flash and Hy4-preview.
2. **Reviewers come from families that produced nothing in the run.** Lint rule T07 and `assign` enforce
   this. Fine-tunes keep their base family: Apex Flash-1 counts as GLM.
3. **⚠️ conditions.** Keep the project non-commercial, never serve a model to others, keep licence notices,
   and add "Built with Muse Spark Open" to the README if Muse is used.
4. **Pin and record** the repository, revision and checkpoint precision of every model in the runs log.
   Hosted endpoints may serve another precision.
5. **Keep sensitive material on your own hardware.** Planted-bug builds of public code may go to hosted
   endpoints. Real targets, findings and anything from the private overlay stay on self-hosted weights.
6. **Read custom code before loading it** (MiMo, MiniMax, Ling repositories). Prefer safetensors from the
   maker's own organisation.

### 5.3 Hardware
- **Weights alone come to about 5.7 TB** for all ten (smallest official checkpoints). Size classes:
  more than one 8-GPU node: MiMo-V2.6-Pro-RL; one 8-GPU node: DeepSeek-V4.1-Flash-1017, Amazon Ergo 1.0, GLM-5.3, Hy4-preview, Muse Spark Open; four GPUs or fewer: Inkling 2 Small, GLM-5.3-Flash, MiMo-V2.6-Flash-RL, MiniMax-M3.1-Flash.
- **Run arms in sequence.** No arm needs more than a handful of models at once.
- **Keep the solo arms on your own weights.** If hosted endpoints serve the lab code, keep the solo arms
  (SX, SY in `redteam-eval`) on self-hosted weights or one provider per model, so that miss correlations
  are not confounded by different quantisations.

### 5.4 Turn the priors into measurements
1. Run each of the ten solo on the planted-bug set, three seeds each. Log the runs in the `redteam-eval`
   formats.
2. Fit per-model detection and correlation with `team_opt.py attempts --findings --runs --config <model>`,
   and role fit with `orch_metrics.py summary` by role.
3. Write the measured values into the pool and fit files, which `roster.py` started as priors. Then
   re-run `compose` and `assign`.
4. Apply the X1 decision rule: adopt the composed team only if it beats DeepSeek-V4.1-Flash-1017 x k at
   the operating budget on paired planted bugs.

---

## 6. Companions and specialists
| Model | Maker | Total / active (B) | Weights | Licence | Use it for | Download |
| --- | --- | --- | --- | --- | --- | --- |
| **Inkling 2 Mini** | Thinking Machines Lab | 26.4 / 5.4 | 20 GB | ✅ (use policy) Apache-2.0 plus Model Acceptable Use Policy | Runs on one 32 GB GPU, a DGX Spark or a 32 GB Apple-silicon laptop; the cheap arm for repeats. | [Hugging Face](https://huggingface.co/thinkingmachines/Inkling-2-Mini) |
| **Qwen3.8-27B** | Alibaba (Qwen) | 27 / 27 | 27 GB | ✅ Apache-2.0 | Dense single-GPU model; base of a security fine-tune that topped CyberGym (weights not released), so a good base for your own fine-tunes. | [Hugging Face](https://huggingface.co/Qwen/Qwen3.8-27B) |
| **gpt-oss-120b** | OpenAI | 117 / 5.1 | 65 GB | ✅ Apache-2.0 plus gpt-oss usage policy | OpenAI's newest open-weight language model; well behind the 2026 models; full chain of thought; cheap control arm. | [Hugging Face](https://huggingface.co/openai/gpt-oss-120b) |
| **Apex Flash-1** | Cantina | 321 / 18 | 642 GB | ✅ MIT (base GLM-5.3-Flash also MIT) | Security worker trained to pursue a finding and check the target's final state; a fine-tune of GLM-5.3-Flash, so the same family for diversity rules. | [Hugging Face](https://huggingface.co/cantina-security/apex-flash-1) |
| **gpt-oss-safeguard-20b** | OpenAI | 21 / 3.6 | 16 GB | ✅ Apache-2.0 | Applies your own written policy (for example allowed sandbox actions) to agent actions; a 120b version also exists. | [Hugging Face](https://huggingface.co/openai/gpt-oss-safeguard-20b) |
| **gpt-oss-20b** | OpenAI | 21 / 3.6 | 16 GB | ✅ Apache-2.0 plus gpt-oss usage policy | Laptop-class triage and summarising. | [Hugging Face](https://huggingface.co/openai/gpt-oss-20b) |

---

## 7. Left out

### 7.1 Strong models that are not cleared or not downloadable
| Model | Maker | Status | Why | Evidence | Link |
| --- | --- | --- | --- | --- | --- |
| **Kimi K3.1 Pro** | Moonshot AI | ❌ | Model-as-a-service operators above US$20M revenue need a separate agreement; the internal-use exemption does not cover outputs made available to third parties, which a public repository does. | AA 47; BL 71.5; CWE-v2 45.3 | [link](https://huggingface.co/moonshotai/Kimi-K3.1-Pro) |
| **Hy4** | Tencent | ❌ | Section 10: a model-as-a-service operator above US$50M revenue needs a separate written licence before using the model, unless use is solely internal and neither the model nor its outputs reach third parties. | AA 35; BL 67.6; CWE-v2 64.1 | [link](https://huggingface.co/tencent/Hy4) |
| **XekRung-1.5-27B-Preview** | Alibaba Security | not released | Not downloadable. | - | [link](https://arxiv.org/abs/2605.00072) |

Kimi K3 uses the same Moonshot licence family as Kimi K3.1 Pro. Its licence was not read in full, so it is
treated as not cleared ❓. Step 5 Preview (StepFun) and Atria Dawn Preview (Shanghai AI Laboratory) report
CyberGym 84.7 and 86.5, but their licences were not checked.

### 7.2 Usable models below the line
| Rank | Model | Licence | Why not in the ten | Download |
| --- | --- | --- | --- | --- |
| 11 | Ling-3.1-flash | ✅ MIT | ranked below the ten picks | [Hugging Face](https://huggingface.co/inclusionAI/Ling-3.1-flash) |
| 15 | Inkling-Small | ✅ (use policy) Apache-2.0 plus Model Acceptable Use Policy | ranked below the ten picks | [Hugging Face](https://huggingface.co/thinkingmachines/Inkling-Small) |
| 16 | Qwen3.8-Max (Qwen3.8-2.4T-A95B) | ⚠️ Qwen3.8-Max licence | ranked below the ten picks | [Hugging Face](https://huggingface.co/Qwen/Qwen3.8-2.4T-A95B) |
| 17 | Inkling | ✅ (use policy) Apache-2.0 plus Model Acceptable Use Policy | ranked below the ten picks | [Hugging Face](https://huggingface.co/thinkingmachines/Inkling) |
| 18 | Mistral Large 4 | ⚠️ Mistral Ecosystem Open-Weight licence (modified MIT) | ranked below the ten picks | [Hugging Face](https://huggingface.co/blog/mistral-large4) |
| 19 | NVIDIA Nemotron 3 Ultra | ✅ OpenMDW-1.1 | ranked below the ten picks | [Hugging Face](https://huggingface.co/nvidia/NVIDIA-Nemotron-3-Ultra-550B-A55B-BF16) |

---

## 8. What changed in the skills
The roster is part of the [`redteam-team-optimiser`](../.github/skills/redteam-team-optimiser/SKILL.md) skill.

| File | What it does |
|---|---|
| `templates/open-models.yaml` | 25 entries: size, weights footprint, inputs, licence status and conditions, use-policy flag, download and licence links, evidence |
| `scripts/roster.py` | `rank` (with `--sensitivity`), `list` (filters by status, role, memory, input type, family), `show`, `fit` and `pool` (starting files for `assign` and `compose`), `markdown` |
| `reference/open-models.md` | The ten with links, staffing rules, method, scores, companions, exclusions, refresh procedure |
| `examples/fit.open-models.yaml`, `examples/pool.open-models.yaml` | Generated starting files, marked as priors |
| `tests/test_roster.py` | 12 checks, including that use-policy models never fill the PoC role and that the examples match the generator |

The optimiser's `SKILL.md` now lists the ten with download links. `redteam-team-design`, `redteam-eval`,
`experiments.md`, `formats.md` and the package README point to the roster.

```bash
cd .github/skills/redteam-team-optimiser
python scripts/roster.py rank --sensitivity
python scripts/roster.py list --role poc-builder --max-vram 400
python scripts/roster.py fit --out fit.yaml && python scripts/team_opt.py assign fit.yaml
python scripts/roster.py pool --out pool.yaml && python scripts/team_opt.py compose pool.yaml --enumerate 3
```

---

## 9. Caveats
- **Self-reported and harness-dependent numbers.** Makers run their own harnesses, and several compare
  rivals on settings that may not suit them. For example, Amazon's table gives Muse Spark Open 5.1 on
  Terminal-Bench 4.0.
- **Young models.** Ergo is five days old and Inkling 2 Mini sixteen days. Their scores will move.
- **Licences and use policies change.** Thinking Machines, Meta and Amazon can revise their policies.
  Pin the revision you checked, and re-read the licence file on the day you publish.
- **Check your own obligations.** If you work for an organisation, its open-source and legal review may
  apply. Confirm the ⚠️ readings (Ergo, GLM-5.3, MiniMax, Muse) before publishing results that name them.
- **Responsible use.** Test only systems you own or are authorised to test; report real findings through
  coordinated disclosure.

---

## 10. Sources
**Model cards, downloads and licences**
- Amazon Ergo: [model card](https://huggingface.co/Amazon-FMR/Ergo) · [licence](https://huggingface.co/Amazon-FMR/Ergo/blob/main/LICENSE.md) · [Bedrock model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0.html)
- Thinking Machines Lab: [Inkling card](https://thinkingmachines.ai/model-card/inkling/) · [Inkling-Small card](https://thinkingmachines.ai/model-card/inkling-small/) · [Inkling 2 Small card](https://thinkingmachines.ai/model-card/inkling-2-small/) · [Inkling 2 Mini](https://huggingface.co/thinkingmachines/Inkling-2-Mini) · [Model Acceptable Use Policy](https://thinkingmachines.ai/model-acceptable-use-policy/) · [Inkling launch post](https://thinkingmachines.ai/news/introducing-inkling/)
- OpenAI: [gpt-oss repository](https://github.com/openai/gpt-oss) · [usage policy](https://github.com/openai/gpt-oss/blob/main/USAGE_POLICY) · [gpt-oss model card](https://arxiv.org/abs/2508.10925) · [gpt-oss-safeguard announcement](https://openai.com/index/introducing-gpt-oss-safeguard/)
- [DeepSeek-V4.1-Flash-1017](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1017) · [GLM-5.3](https://huggingface.co/zai-org/GLM-5.3) and [its licence](https://huggingface.co/zai-org/GLM-5.3/blob/main/LICENSE) · [GLM-5.3-Flash](https://huggingface.co/zai-org/GLM-5.3-Flash)
- [MiMo-V2.6-Pro-RL](https://huggingface.co/XiaomiMiMo/MiMo-V2.6-Pro-RL) · [MiMo-V2.6-Flash-RL](https://huggingface.co/XiaomiMiMo/MiMo-V2.6-Flash-RL) · [MiniMax-M3.1-Flash](https://huggingface.co/MiniMaxAI/MiniMax-M3.1-Flash) and [its licence](https://huggingface.co/MiniMaxAI/MiniMax-M3.1-Flash/blob/main/LICENSE)
- [Hy4-preview](https://huggingface.co/tencent/Hy4-preview) · [Hy4 licence, section 10](https://huggingface.co/tencent/Hy4/blob/main/LICENSE) · [Ling-3.1-flash](https://huggingface.co/inclusionAI/Ling-3.1-flash) · [Qwen3.8-27B](https://huggingface.co/Qwen/Qwen3.8-27B) · [Qwen3.8-Max licence](https://huggingface.co/Qwen/Qwen3.8-2.4T-A95B/blob/main/LICENSE)
- Muse Spark Open: [weights and licence](https://huggingface.co/meta-models/Muse-Spark-Open-816B-A42B) · [documentation](https://dev.meta.ai/docs/muse-spark-open) · [checkpoints](https://dev.meta.ai/docs/muse-spark-open/get-the-model) · [launch post](https://pytorch.org/blog/muse-spark-open/)
- [Kimi K3.1 Pro](https://huggingface.co/moonshotai/Kimi-K3.1-Pro) · XekRung: [technical report](https://arxiv.org/abs/2605.00072) and [CyberGym write-up](https://alibaba-velldepth.github.io/writeups/model-track.html) · [Apex Flash-1](https://huggingface.co/cantina-security/apex-flash-1)

**Independent indexes, benchmarks and evaluations**
- [Artificial Analysis](https://artificialanalysis.ai/) Intelligence Index v5. Values as quoted on: the third-party row of the [Inkling 2 Small card](https://huggingface.co/thinkingmachines/Inkling-2-Small) (DeepSeek, GLM, MiMo, MiniMax, Muse, Mistral, Inkling 2 Small); [The AI Rankings](https://theairankings.com/best-open-source-llms/) and [LMSpedia](https://lmspedia.org/best-open-weights-models-december-2026/) (Ergo, Kimi K3.1 Pro); [Open LLM Radar](https://open-llm-radar.com/models/inkling-2-mini) (Inkling 2 Mini, Qwen3.8-27B); [Artificial Analysis Hy4 page](https://artificialanalysis.ai/models/tencent-hy4); gpt-oss-120b ❓ from a [third-party listing](https://serenitiesai.com/benchmark/models/gpt-oss-120b)
- [BenchLeader open-weights board](https://www.benchleader.com/leaderboards/best/open-weights-top), data as of 6 December 2026
- [BenchLM cybersecurity tables](https://benchlm.ai/cybersecurity) (CWE-bench v2 run by its maintainers; CyberGym and SEC-Bench Pro mostly maker-reported) · [BenchLM CyberGym table](https://benchlm.ai/benchmarks/cybergym) · [BenchLM gpt-oss-120b page](https://benchlm.ai/models/gpt-oss-120b) · [CyberGym leaderboard](https://www.cybergym.io/cybergym/)
- [CAISI's GLM-5.3 assessment and the open-model cyber lag, summarised by the Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-caisi-glm53-open-weight-cyber-policy-20261/)
- [AgentsPulse review of open-weight models](https://agentspulse.github.io/tutorials/best-open-weight-models/) (mutation study and lag estimates)

