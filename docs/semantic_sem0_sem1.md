# SEM0 + SEM1 infrastructure pilot

**Status (updated 2026-10-27):** implementation and offline mock validation are local. **OBSERVED:** `results/semantic/sem1_qwen14b_live_v2` records a successful, independently valid single smoke request to `Qwen/Qwen2.5-Coder-14B-Instruct-AWQ`. This establishes endpoint connectivity only; GPU compatibility details, LangSmith live tracing, and semantic-auditing accuracy remain **TBD**. This infrastructure does not analyze SkillTrustBench content and does not change MG1/MG2 artifacts.

## Scope and safety boundary

SEM0 hosts an authenticated OpenAI-compatible vLLM endpoint in a private Kaggle session. SEM1 exercises that endpoint through a deterministic LangGraph workflow. The only implemented request is a harmless synthetic smoke test. Benchmark content is never loaded, executed, or transmitted.

The requested `llmhosting.ipynb` was not found in the workspace. Therefore, `notebooks/llmhosting_sem0_sanitized.ipynb` is a new sanitized template, not a transformed copy. It has no saved outputs, tokens, or endpoint values.

The template defaults to `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`, tensor parallelism 2, and maximum model length 8192. It fails explicitly unless two suitable GPUs are visible. A smaller model/tensor-parallel setting is an operator-selected fallback, not an automatically substituted result. Kaggle documents T4 x2 and P100 runtime profiles, but allocation and compatibility must be checked in the actual session.

## Kaggle setup

1. Create a private Kaggle notebook, enable Internet, and select T4 x2.
2. In Add-ons → Secrets, attach `HF_TOKEN`, `NGROK_AUTH_TOKEN`, and a newly generated random `VLLM_API_KEY`.
3. Import the sanitized notebook and run cells in order. It records installed package versions at runtime and separately reports GPU inventory.
4. Confirm all readiness states: process started, reachable, authenticated, model loaded, and inference passed.
5. Copy `PUBLIC_BASE_URL` only from the trusted live variable to local configuration. Do not save it in notebook output.
6. Stop the tunnel and process after the test. Revoke/rotate any credential that was previously committed, printed, or included in saved output.

The template exposes only `/v1/models` and `/v1/chat/completions` through a bearer-authenticated proxy. vLLM documents that its own `--api-key` does not protect every server route, so forwarding raw vLLM through ngrok is not accepted here. The tunnel uses HTTPS, but ngrok terminates TLS at its edge by default; this is not end-to-end zero-knowledge encryption.

Primary references: [Kaggle notebooks](https://www.kaggle.com/docs/notebooks), [Kaggle User Secrets](https://www.kaggle.com/discussions/product-feedback/114053), [vLLM OpenAI-compatible server](https://docs.vllm.ai/en/stable/serving/openai_compatible_server/), [vLLM serve options](https://docs.vllm.ai/en/stable/cli/serve/), and [ngrok security](https://ngrok.com/security).

## Local setup and commands

PowerShell:

```powershell
python -m pip install -e ".[semantic]"
Copy-Item .env.example .env
python -m auditor.semantic check-health
python -m auditor.semantic smoke-test --output-dir results/semantic/sem1_infrastructure_pilot_v1
python -m auditor.semantic validate-run --run-dir results/semantic/sem1_infrastructure_pilot_v1
```

Git Bash:

```bash
python -m pip install -e '.[semantic]'
cp .env.example .env
python -m auditor.semantic check-health
python -m auditor.semantic smoke-test --output-dir results/semantic/sem1_infrastructure_pilot_v1
python -m auditor.semantic validate-run --run-dir results/semantic/sem1_infrastructure_pilot_v1
```

Offline acceptance path:

```powershell
python -m auditor.semantic smoke-test --mock --output-dir results/semantic/sem1_infrastructure_pilot_v1
python -m auditor.semantic validate-run --run-dir results/semantic/sem1_infrastructure_pilot_v1
```

Mock failures use `--mock-outcome timeout|auth|unreachable|model`. Authentication, model/route, configuration, and malformed-response errors are non-retryable. Timeout, connection, rate-limit, and server errors use bounded exponential backoff. Concurrency is bounded by `SEMANTIC_LLM_MAX_CONCURRENCY`.

## Workflow, checkpoints, and outputs

The fixed StateGraph is `validate_config → health → prepare → invoke → validate_response → metrics → persist`. Health or invocation failure routes directly to metrics and persistence. It cannot execute tools or arbitrary code.

The adjacent SQLite checkpoint stores only status, health, and aggregate metrics; prompts, responses, keys, and endpoints are excluded. Supplying the same `--run-id` and checkpoint resumes a completed graph without another model invocation. Existing output directories are rejected.

Use a dedicated virtual environment rather than a shared global interpreter when possible. The run directory contains `manifest.json`, `workflow_runs.parquet`, `llm_calls.parquet`, `endpoint_health.parquet`, and `run_validation.json`. Prompt and response text are never persisted; only hashes, response length, latency, tokens, model, attempts, status, and timestamps are stored. The local client honestly records remote GPU telemetry as `unavailable_remote_not_exposed`; the Kaggle notebook reports its own GPU inventory separately.

The interfaces reserve `case_id`, `skill_id`, `file_id`, `op_id`, `flow_id`, `source_span`, `flow_status`, and `evidence_id` for SEM2. SEM1 does not read or mutate MG2 and does not invent semantic labels.

## LangSmith privacy

Tracing is off by default. When enabled, the integration sends metadata-only inputs and aggregate outputs to project `kltn-semantic-alignment-v1`; failure is nonfatal. Standard automatic tracing can transmit prompts and model outputs, so it must not be enabled for benchmark content without an approved redaction/data-governance decision. See [LangSmith data-plane documentation](https://docs.langchain.com/langsmith/data-plane).

## Troubleshooting

- `configuration`: replace placeholders and use HTTPS; the loader normalizes one trailing `/v1`.
- `authentication`: local and Kaggle keys must match. It is not retried.
- `model_not_loaded`: verify the served model ID and inspect the private log for OOM/quantization issues.
- `unreachable`: verify that the Kaggle session and ephemeral tunnel are alive.
- `timeout`: health does not claim inference passed until chat completion succeeds.
- `invalid_json` / `invalid_response`: raw bodies are deliberately not logged.
- output exists: choose a new versioned directory; runs are never overwritten.
