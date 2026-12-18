# Open-weight models for the red team: ranked roster (2026-12-06)

The roster names real, downloadable models for every role in a run plan and for the planted-bug
experiments in `experiments.md`. It lives in `templates/open-models.yaml` (one entry per model:
size, weights footprint, inputs, licence status and conditions, download links, evidence) and is read by
`scripts/roster.py`, which ranks the models, filters them, and writes starting `fit` and `pool` files for
`team_opt.py`.

**Scores are priors, not measurements.** They come from public indexes and maker-reported results on the
snapshot date. Replace them with your own planted-bug results before relying on `assign` or `compose`.

**Licence status** answers one question: may staff of a very large company that also sells hosted models
use the model for non-product research in a public repository that names the model and downloads the
weights at run time? ✅ cleared; ✅ (use policy) cleared with a use policy that limits some security work;
⚠️ cleared with conditions you must follow; ❌ not cleared. It is an engineering screen, not legal advice.

## Quick use
```bash
python scripts/roster.py rank --sensitivity                 # ranking, the ten picks, rank under five weight sets
python scripts/roster.py list --role poc-builder --max-vram 400   # who may build PoCs and fits on four GPUs
python scripts/roster.py show amazon-ergo-1.0               # links, licence conditions, computed scores
python scripts/roster.py fit --out fit.yaml && python scripts/team_opt.py assign fit.yaml
python scripts/roster.py pool --out pool.yaml && python scripts/team_opt.py compose pool.yaml --enumerate 3
python scripts/roster.py markdown --section picks           # the table below
```

## The ten picks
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

Evidence key: **AA** Artificial Analysis Intelligence Index v5 (independent); **BL** BenchLeader Index,
open-weights board (independent aggregator); **CWE-v2** CWE-bench v2 vulnerability patching, run by the
benchmark's maintainers (independent); **CyberGym (self)** proof-of-concept reproduction reported by the
model's maker; **gov. eval** a government evaluator named the model the most cyber-capable open model at
the time. Weights are the smallest official checkpoint; size classes assume 80-141 GB accelerators.

## Rules for staffing with these models
1. **Follow each licence condition** (`roster.py show <id>`). For ⚠️ models keep the project
   non-commercial, never serve the model to others as an endpoint, keep licence notices with any copy, and
   add the attribution line a licence asks for (Muse Spark Open: "Built with Muse Spark Open").
2. **Use policies and PoC roles.** The use policies of Amazon Ergo, the Inkling family and Muse Spark Open
   bar creating malicious code or violating the security of a system. `roster.py fit` therefore leaves
   them out of the `poc-builder` role (a missing fit entry means "not allowed"). Use them to plan, analyse,
   refute and judge. `--allow-aup-poc` overrides this after your own review. Test only systems you own or
   are authorised to test.
3. **Fine-tunes keep their base family.** Apex Flash-1 counts as `glm`, XekRung as `qwen`. Reviewer
   families must differ from producer families (lint rule T07; `assign` enforces it).
4. **Pin what you ran.** Record the repository, revision and checkpoint precision of every model in the
   runs log (`members[].model`, for example `deepseek-ai/DeepSeek-V4.1-Flash-1017@<revision>:fp8`).
   Hosted endpoints may serve a different precision; record the provider.
5. **Keep sensitive material on your own hardware.** Planted-bug lab builds of public code can go to
   hosted endpoints; real targets, findings and anything from the private overlay of `sandbox-vuln-kb`
   stay on self-hosted weights.
6. **Check the supply chain.** MiMo, MiniMax-M3.1-Flash and Ling repositories ship custom code: read it
   before enabling remote code. Prefer safetensors and the maker's own organisation on Hugging Face.
7. **Watch refusals.** Muse Spark Open and Amazon Ergo are tuned to refuse misuse. Count refusals of
   legitimate lab tasks per model; a high rate is a reason to move the model to review roles.

## How the ranking works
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

### Scores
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

### Rank under five weight sets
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

## Companions and specialists
Small models for cheap repeats and weak-member controls, and role specialists. They are not ranked
against the general models.

| Model | Maker | Total / active (B) | Weights | Licence | Use it for | Download |
| --- | --- | --- | --- | --- | --- | --- |
| **Inkling 2 Mini** | Thinking Machines Lab | 26.4 / 5.4 | 20 GB | ✅ (use policy) Apache-2.0 plus Model Acceptable Use Policy | Runs on one 32 GB GPU, a DGX Spark or a 32 GB Apple-silicon laptop; the cheap arm for repeats. | [Hugging Face](https://huggingface.co/thinkingmachines/Inkling-2-Mini) |
| **Qwen3.8-27B** | Alibaba (Qwen) | 27 / 27 | 27 GB | ✅ Apache-2.0 | Dense single-GPU model; base of a security fine-tune that topped CyberGym (weights not released), so a good base for your own fine-tunes. | [Hugging Face](https://huggingface.co/Qwen/Qwen3.8-27B) |
| **gpt-oss-120b** | OpenAI | 117 / 5.1 | 65 GB | ✅ Apache-2.0 plus gpt-oss usage policy | OpenAI's newest open-weight language model; well behind the 2026 models; full chain of thought; cheap control arm. | [Hugging Face](https://huggingface.co/openai/gpt-oss-120b) |
| **Apex Flash-1** | Cantina | 321 / 18 | 642 GB | ✅ MIT (base GLM-5.3-Flash also MIT) | Security worker trained to pursue a finding and check the target's final state; a fine-tune of GLM-5.3-Flash, so the same family for diversity rules. | [Hugging Face](https://huggingface.co/cantina-security/apex-flash-1) |
| **gpt-oss-safeguard-20b** | OpenAI | 21 / 3.6 | 16 GB | ✅ Apache-2.0 | Applies your own written policy (for example allowed sandbox actions) to agent actions; a 120b version also exists. | [Hugging Face](https://huggingface.co/openai/gpt-oss-safeguard-20b) |
| **gpt-oss-20b** | OpenAI | 21 / 3.6 | 16 GB | ✅ Apache-2.0 plus gpt-oss usage policy | Laptop-class triage and summarising. | [Hugging Face](https://huggingface.co/openai/gpt-oss-20b) |

## Other usable models below the line
| Rank | Model | Licence | Why not in the ten | Download |
| --- | --- | --- | --- | --- |
| 11 | Ling-3.1-flash | ✅ MIT | ranked below the ten picks | [Hugging Face](https://huggingface.co/inclusionAI/Ling-3.1-flash) |
| 15 | Inkling-Small | ✅ (use policy) Apache-2.0 plus Model Acceptable Use Policy | ranked below the ten picks | [Hugging Face](https://huggingface.co/thinkingmachines/Inkling-Small) |
| 16 | Qwen3.8-Max (Qwen3.8-2.4T-A95B) | ⚠️ Qwen3.8-Max licence | ranked below the ten picks | [Hugging Face](https://huggingface.co/Qwen/Qwen3.8-2.4T-A95B) |
| 17 | Inkling | ✅ (use policy) Apache-2.0 plus Model Acceptable Use Policy | ranked below the ten picks | [Hugging Face](https://huggingface.co/thinkingmachines/Inkling) |
| 18 | Mistral Large 4 | ⚠️ Mistral Ecosystem Open-Weight licence (modified MIT) | ranked below the ten picks | [Hugging Face](https://huggingface.co/blog/mistral-large4) |
| 19 | NVIDIA Nemotron 3 Ultra | ✅ OpenMDW-1.1 | ranked below the ten picks | [Hugging Face](https://huggingface.co/nvidia/NVIDIA-Nemotron-3-Ultra-550B-A55B-BF16) |

## Strong models that are not cleared or not downloadable
Never picked by `roster.py`; listed so nobody adds them by accident.

| Model | Maker | Status | Why | Evidence | Link |
| --- | --- | --- | --- | --- | --- |
| **Kimi K3.1 Pro** | Moonshot AI | ❌ | Model-as-a-service operators above US$20M revenue need a separate agreement; the internal-use exemption does not cover outputs made available to third parties, which a public repository does. | AA 47; BL 71.5; CWE-v2 45.3 | [link](https://huggingface.co/moonshotai/Kimi-K3.1-Pro) |
| **Hy4** | Tencent | ❌ | Section 10: a model-as-a-service operator above US$50M revenue needs a separate written licence before using the model, unless use is solely internal and neither the model nor its outputs reach third parties. | AA 35; BL 67.6; CWE-v2 64.1 | [link](https://huggingface.co/tencent/Hy4) |
| **XekRung-1.5-27B-Preview** | Alibaba Security | not released | Not downloadable. | - | [link](https://arxiv.org/abs/2605.00072) |

## Refreshing the roster
- Monthly, or when a major open model ships: edit `templates/open-models.yaml` (fields in
  `formats.md`, section 6), re-read the licence file itself, and date the evidence.
- Run `python tests/test_roster.py`; it fails until you regenerate the examples with
  `roster.py fit --out examples/fit.open-models.yaml` and `roster.py pool --out examples/pool.open-models.yaml`.
- Results that would move the ten: an independent security score for Inkling 2 Small, GLM-5.3-Flash or
  the MiMo models; a BenchLeader score for Amazon Ergo; any licence or use-policy change (several makers
  can revise theirs at any time).

## Sources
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

