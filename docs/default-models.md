# Default Models

These ten open-weight models are the default roster for multi-model source reviews.
[templates/teams.example.json](../templates/teams.example.json) defines them with
the aliases and families below. The runner has no built-in models: it calls only the
models in your configuration, so copy the template and remove those you will not use.

Links, licences and provider counts were checked on 2026-12-16. Recheck them before
approving a run; model cards, licences and provider listings change.

## Roster

| # | Model | Alias | Family | Suggested use | Size (total / active) | Context | Licence | HF providers |
|---|---|---|---|---|---|---|---|---|
| 1 | [Foundation-Sec-1.1-8B-Instruct](https://huggingface.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct) | `foundation-sec` | `cisco` | Cybersecurity and threat intelligence | 8B dense (Llama 3.1 base) | 64K | Other, see [NOTICE.md](https://huggingface.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct/blob/main/NOTICE.md) | None |
| 2 | [DeepSeek-V4.1-Flash-1017](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1017) | `deepseek-flash` | `deepseek` | Reasoning, code analysis, vulnerability review | 763B / 16B | 1M | MIT | 12 |
| 3 | [Amazon Ergo](https://huggingface.co/Amazon-FMR/Ergo) | `ergo` | `amazon` | Agentic workflows and code reasoning | 1.1T / 55B | 1M | [Amazon Ergo Open-Weights License](https://huggingface.co/Amazon-FMR/Ergo/blob/main/LICENSE.md) | 3 |
| 4 | [GLM-5.3-Flash](https://huggingface.co/zai-org/GLM-5.3-Flash) | `glm-flash` | `glm` | Long-context reasoning and investigation | 320B / 18B | 1M | MIT | 10 |
| 5 | [MiMo-V2.6-Flash-RL](https://huggingface.co/XiaomiMiMo/MiMo-V2.6-Flash-RL) | `mimo-flash` | `mimo` | Agentic reasoning and security workflows | 309B / 15B | 1M | MIT plus use-restriction notice | 1 |
| 6 | [Hy4-preview](https://huggingface.co/tencent/Hy4-preview) ([FP8](https://huggingface.co/tencent/Hy4-preview-FP8)) | `hy4` | `hunyuan` | Large-scale reasoning and log analysis | 770B / 49B | 1M | Apache-2.0 | None |
| 7 | [gpt-oss-120b](https://huggingface.co/openai/gpt-oss-120b) ([20b](https://huggingface.co/openai/gpt-oss-20b)) | `gpt-oss-120b` | `gpt-oss` | General reasoning and incident analysis | 117B / 5.1B | 128K | Apache-2.0 | 9 |
| 8 | [Qwen3-32B](https://huggingface.co/Qwen/Qwen3-32B) | `qwen3-32b` | `qwen` | Technical reasoning and secure code review | 32.8B dense | 32K (131K with YaRN) | Apache-2.0 | 1 |
| 9 | [Qwen2.5-Coder-32B-Instruct](https://huggingface.co/Qwen/Qwen2.5-Coder-32B-Instruct) ([GGUF](https://huggingface.co/Qwen/Qwen2.5-Coder-32B-Instruct-GGUF)) | `qwen-coder` | `qwen` | Code auditing and insecure patterns | 32.5B dense | 128K (32K default config) | Apache-2.0 | 1 |
| 10 | [Devstral Small 1.1 (2507)](https://huggingface.co/mistralai/Devstral-Small-2507) | `devstral-small` | `mistral` | Repository exploration and code review | 24B dense | 128K | Apache-2.0 | None |

"HF providers" counts Hugging Face Inference Providers serving the model. Models
with none need your own server; the template points them at loopback ports.

Qwen3-32B and Qwen2.5-Coder share the `qwen` family because their errors are likely
correlated. `hunt-refute-v1` rejects refuters whose family also produces candidates,
so a Qwen refuter cannot review Qwen candidates.

## Endpoints

The template sends provider-served models through the OpenAI-compatible Hugging Face
router, `https://router.huggingface.co/v1/chat/completions`, authenticated by the
`HF_TOKEN` environment variable. Create a fine-grained token with the "Make calls to
Inference Providers" permission. The router chooses a provider per request unless the
model ID has a suffix such as `:cheapest` or `:<provider>`; the plan cannot identify
the provider, so approve every provider that may serve the model.

Self-hosted models use loopback HTTP with their own key variables, because the runner
binds each key variable to one endpoint origin:

| Alias | Template endpoint | Key variable |
|---|---|---|
| `foundation-sec` | `http://127.0.0.1:8001/v1/chat/completions` | `FOUNDATION_SEC_API_KEY` |
| `hy4` | `http://127.0.0.1:8002/v1/chat/completions` | `HY4_API_KEY` |
| `devstral-small` | `http://127.0.0.1:8003/v1/chat/completions` | `DEVSTRAL_API_KEY` |

Start the server with a matching `--api-key` and keep `model` equal to the server's
served model name. Hy4's published commands use `--served-model-name hy4-preview`;
either change the template's `model` to match or omit that flag.

The runner requests `response_format: {"type": "json_object"}`. Not every provider or
server honours it for every model; a model that returns non-JSON fails that member.

## Before Use

- Confirm the licence and acceptable use policy permit source review of your target.
  Foundation-Sec lists out-of-scope uses; MiMo and Ergo publish use restrictions.
- Source excerpts are disclosed to every provider in the plan. Do not send
  proprietary code to providers whose retention policy you have not approved.
- Benchmarks and suggested uses come from model cards, not from evaluations in this
  repository. See [Open_Model_Top10_for_Team_Experiments.md](Open_Model_Top10_for_Team_Experiments.md)
  for the evidence-based ranking used in team experiments.

## Deployment Resources

- [Hugging Face Inference Providers](https://huggingface.co/docs/inference-providers/index)
- [Hugging Face Inference Endpoints](https://huggingface.co/docs/inference-endpoints/index)
- [vLLM](https://docs.vllm.ai/)
- [SGLang](https://docs.sglang.io/)
- [llama.cpp](https://github.com/ggml-org/llama.cpp)
