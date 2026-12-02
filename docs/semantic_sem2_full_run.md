# SEM2 Full-Corpus Resumable Processing

**Updated:** 2026-10-27  
**Status:** Implementation complete; deterministic mock validation required before live use. Real MG2 retrieval remains blocked until every artifact referenced by the MG2 integration manifest is restored.

## Scope and research boundary

This workflow extracts exact-span semantic claims from explicitly selected `SKILL.md` documents over multiple bounded batches. It does not execute skill content, assign malicious/benign labels, infer safety from missing claims/evidence, or perform SEM3 judgments. Live transmission is opt-in and goes only to the operator-authorized authenticated Kaggle endpoint.

```text
explicit case list -> immutable plan -> resumable claim batches
-> independent batch validation -> offline claims merge
-> independent merged validation -> strict offline MG2 retrieval -> SEM3
```

## Checkpoint architecture

`sem2_checkpoint_v2` uses SQLite table `segments_v2`. Its unique identity includes workflow/experiment ID, case ID, document SHA-256, inclusive segment lines, segment-content SHA-256, model ID, prompt version and content SHA-256, claim schema version, and the normalized inference fingerprint.

The inference fingerprint covers model, mock/live mode, temperature, maximum output tokens, maximum segment tokens, prompt identity, claim schema, structured-output transport mode, and constrained-schema hash. Only `SUCCEEDED` segments are reusable. Cached claims are revalidated for schema identity, stable IDs, current document path, exact line bounds, and excerpt hashes. `FAILED` entries are never successes and are reattempted only with `--retry-failed`.

The legacy case table may coexist but is not accepted as v2 cache evidence. Checkpoints contain normalized claims and bounded metrics only—not documents, raw responses, prompts, credentials, endpoints, or tokens. Each segment commits independently, so interruption can lose at most the active request.

## Plan, batch, and merge semantics

`plan-sem2-batches` verifies the explicit case list against the real ZIP/directory inventory, sorts it deterministically, binds dataset and extraction fingerprints, and atomically writes `selected_case_ids.txt`, `batch_NNNN.txt`, and `plan_manifest.json`. `validate-sem2-plan` proves that every selected case occurs exactly once.

Case statuses are `SUCCEEDED`, `FAILED`, `SKIPPED_DOCUMENT_ERROR`, or `LIMIT_EXCEEDED`. A batch is `COMPLETED` only if every planned case succeeds, including valid zero-claim cases. Otherwise it is `PARTIAL` or `FAILED`. Incomplete attempts are placed under `<output-root>/_partial/<batch-id>/<attempt-id>/`; they never replace the final batch. A matching valid final batch returns `ALREADY_COMPLETED` with zero requests.

Progress is printed as content-free JSON to stderr and published as `segment_status.json`. `inspect-sem2-progress` reconstructs current status from the plan, source hashes, and checkpoint.

Validation failures use closed diagnostic codes: `INVALID_JSON`, `INVALID_JSON_SCHEMA`, `INVALID_CLAIM_FIELDS`, `INVALID_ENUM`, `INVALID_SOURCE_SPAN`, `UNGROUNDED_CLAIM_TEXT`, `SENSITIVE_CONTENT_REJECTED`, `MODEL_ID_MISMATCH`, and `OUTPUT_TRUNCATED`. Truncation is reported only when the OpenAI-compatible response explicitly returns `finish_reason=length`; reaching the configured token count alone is insufficient. Checkpoint/progress metadata is bounded to numeric locations/counts, controlled field names, hashes, normalized finish reason, and token counts. Model output, prompts, source content, targets, URLs, and secret values are not stored.

**OBSERVED:** the current Kaggle deployment runs vLLM `0.6.3.post1`, and its verified constrained transport is top-level `guided_json` on `/v1/chat/completions`. SEM2 identifies this as `guided_json_vllm`. The schema closes the envelope and claim objects, requires every claim field, and uses JSON Schema `enum` for controlled values.

A synthetic content-free preflight runs before benchmark loading and requires HTTP success, valid JSON, and probe-schema conformance. Diagnostics are `STRUCTURED_OUTPUT_UNSUPPORTED`, `STRUCTURED_OUTPUT_PROBE_HTTP_ERROR`, `STRUCTURED_OUTPUT_PROBE_INVALID_JSON`, `STRUCTURED_OUTPUT_PROBE_SCHEMA_MISMATCH`, and `STRUCTURED_OUTPUT_PROBE_TRUNCATED`. The client may try another explicitly configured constrained mode, but never sends an unconstrained fallback request.

Existing successful segment rows remain reusable only within their original extraction identity. Source-anchor extraction changes the prompt, model-response schema, structured-output identity, inference fingerprint, and plan schema (`sem2_batch_plan_v5`). Preserve all v1–v5 plans/checkpoints unchanged. The failed 1,024-token gate remains in its v5 artifact namespace. The 2,048-token one-case gate uses its own v6 artifact namespace; create the distinct full-corpus anchor v6 plan only after that gate succeeds.

`merge-sem2-claims` performs no inference. It requires all batches to be valid, complete, disjoint, and bound to the same dataset/model/mode/prompt/schema/configuration. It rejects missing, unexpected, or overlapping cases, claim conflicts, and mock/live mixing. `--allow-partial` explicitly creates a `PARTIAL` research-recovery bundle; it is not an authoritative full result.

## Context budget

Before inference, the approximate budget must satisfy:

```text
estimated system prompt + max segment tokens + max output tokens + 512 reserve <= 8192
```

The estimator is character-based, so unusually token-dense text may require a smaller separately planned segment limit.

## Windows Git Bash environment

```bash
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
export KAGGLE_LLM_BASE_URL='https://YOUR-PRIVATE-ENDPOINT/v1'
export KAGGLE_LLM_API_KEY='YOUR-ROTATED-KEY'
export KAGGLE_LLM_MODEL='Qwen/Qwen2.5-Coder-14B-Instruct-AWQ'
export SEMANTIC_LLM_TEMPERATURE='0'
export SEMANTIC_LLM_MAX_TOKENS='2048'
export SEMANTIC_LLM_TIMEOUT_SECONDS='180'
export SEMANTIC_LLM_MAX_RETRIES='2'
export SEMANTIC_LLM_MAX_CONCURRENCY='1'
export SEMANTIC_STRUCTURED_OUTPUT_MODE='guided_json_vllm'
export LANGSMITH_TRACING='false'
```

Never store real credentials or endpoint values in tracked files, plans, logs, or reports.

## Five-case rehearsal

Do not execute this rehearsal or any larger batch until the mandatory `case_00000` live gate in `docs/semantic_sem2_methodology.md` has completed and independently validated under the same model, nonblank-anchor prompt v4, source-anchor schema hash, temperature, and output-token limit.

```bash
head -n 5 experiments/semantic/sem2_full_case_ids_v1.txt > experiments/semantic/sem2_live_5_case_ids_v1.txt

python -m auditor.semantic plan-sem2-batches \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip' \
  --case-ids-file 'experiments/semantic/sem2_live_5_case_ids_v1.txt' \
  --batch-size 5 --plan-dir 'experiments/semantic/sem2_qwen14b_anchor_5_plan_v6' \
  --model-id 'Qwen/Qwen2.5-Coder-14B-Instruct-AWQ' \
  --max-output-tokens 2048 --max-segment-tokens 5000 \
  --structured-output-mode guided_json_vllm --live

python -m auditor.semantic validate-sem2-plan \
  --plan-dir 'experiments/semantic/sem2_qwen14b_anchor_5_plan_v6' \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip'

python -m auditor.semantic run-sem2-batch \
  --plan-dir 'experiments/semantic/sem2_qwen14b_anchor_5_plan_v6' --batch-id batch_0001 \
  --output-root 'results/semantic/sem2_qwen14b_anchor_5_batches_v6' \
  --checkpoint-root 'results/semantic/sem2_anchor_checkpoints_v6' \
  --live --resume --retry-failed
```

## Fifty-case rehearsal

```bash
head -n 50 experiments/semantic/sem2_full_case_ids_v1.txt > experiments/semantic/sem2_live_50_case_ids_v1.txt

python -m auditor.semantic plan-sem2-batches \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip' \
  --case-ids-file 'experiments/semantic/sem2_live_50_case_ids_v1.txt' \
  --batch-size 10 --plan-dir 'experiments/semantic/sem2_qwen14b_anchor_50_plan_v6' \
  --model-id 'Qwen/Qwen2.5-Coder-14B-Instruct-AWQ' \
  --max-output-tokens 2048 --max-segment-tokens 5000 \
  --structured-output-mode guided_json_vllm --live

for batch_file in experiments/semantic/sem2_qwen14b_anchor_50_plan_v6/batch_*.txt; do
  batch_id="$(basename "$batch_file" .txt)"
  python -m auditor.semantic run-sem2-batch \
    --plan-dir 'experiments/semantic/sem2_qwen14b_anchor_50_plan_v6' --batch-id "$batch_id" \
    --output-root 'results/semantic/sem2_qwen14b_anchor_50_batches_v6' \
    --checkpoint-root 'results/semantic/sem2_anchor_checkpoints_v6' \
    --live --resume --retry-failed || break
done
```

Validate any completed batch:

```bash
python -m auditor.semantic validate-sem2-batch \
  --plan-dir 'experiments/semantic/sem2_qwen14b_anchor_50_plan_v6' \
  --batch-id batch_0001 \
  --run-dir 'results/semantic/sem2_qwen14b_anchor_50_batches_v6/batch_0001'
```

## All 5,520 selected cases

The observed local list contains 5,520 unique IDs; the plan validator is authoritative.

```bash
python -m auditor.semantic plan-sem2-batches \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip' \
  --case-ids-file 'experiments/semantic/sem2_full_case_ids_v1.txt' \
  --batch-size 50 --plan-dir 'experiments/semantic/sem2_full_qwen14b_anchor_plan_v6' \
  --model-id 'Qwen/Qwen2.5-Coder-14B-Instruct-AWQ' \
  --max-output-tokens 2048 --max-segment-tokens 5000 \
  --structured-output-mode guided_json_vllm --live

python -m auditor.semantic validate-sem2-plan \
  --plan-dir 'experiments/semantic/sem2_full_qwen14b_anchor_plan_v6' \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip'

for batch_file in experiments/semantic/sem2_full_qwen14b_anchor_plan_v6/batch_*.txt; do
  batch_id="$(basename "$batch_file" .txt)"
  python -m auditor.semantic run-sem2-batch \
    --plan-dir 'experiments/semantic/sem2_full_qwen14b_anchor_plan_v6' --batch-id "$batch_id" \
    --output-root 'results/semantic/sem2_qwen14b_anchor_batches_v6' \
    --checkpoint-root 'results/semantic/sem2_anchor_checkpoints_v6' \
    --live --resume --retry-failed || break
done
```

After Kaggle expires, restart it, update only the endpoint/credentials, and rerun the same batch command. Do not change the plan identity. Inspect without inference:

```bash
python -m auditor.semantic inspect-sem2-progress \
  --plan-dir 'experiments/semantic/sem2_full_qwen14b_anchor_plan_v6' \
  --batch-id batch_0001 \
  --checkpoint-root 'results/semantic/sem2_anchor_checkpoints_v6'
```

For a batch containing older generic `ClaimValidationError` failures, retry it with the same immutable plan and checkpoint namespace:

```bash
PLAN='experiments/semantic/sem2_full_qwen14b_anchor_plan_v6'
BATCH_ID='batch_0001'
BATCHES='results/semantic/sem2_qwen14b_anchor_batches_v6'
CHECKPOINTS='results/semantic/sem2_anchor_checkpoints_v6'

python -m auditor.semantic run-sem2-batch \
  --plan-dir "$PLAN" --batch-id "$BATCH_ID" \
  --output-root "$BATCHES" --checkpoint-root "$CHECKPOINTS" \
  --live --resume --retry-failed

python -m auditor.semantic inspect-sem2-progress \
  --plan-dir "$PLAN" --batch-id "$BATCH_ID" \
  --checkpoint-root "$CHECKPOINTS"
```

The retry preserves successful segments, retries failures, and prints only bounded diagnostics. If the batch remains incomplete, the detailed `segment_status.json` is in the newly reported `_partial` output directory.

Merge and validate after all batches complete:

```bash
python -m auditor.semantic merge-sem2-claims \
  --plan-dir 'experiments/semantic/sem2_full_qwen14b_anchor_plan_v6' \
  --batches-root 'results/semantic/sem2_qwen14b_anchor_batches_v6' \
  --output-dir 'results/semantic/sem2_qwen14b_anchor_full_claims_v6'

python -m auditor.semantic validate-sem2 \
  --run-dir 'results/semantic/sem2_qwen14b_anchor_full_claims_v6' \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip'
```

### RSA Full LIVE v4 (OBSERVED 2026-11-18)

The validated immutable plan is `experiments/semantic/rsa_sem2_full_plan_v4` with plan ID `sem2plan_f2e51b1c00ddce3deabfcda1`, 100 cases in ten batches, endpoint model ID `Qwen2.5-32B`, prompt v5, `structured_outputs_vllm`, max output 4,096, and max segment 2,500. The final merged bundle is recoverable at `results/semantic_archive/rsa_sem2_qwen32b_full_v4/final`; the canonical reviewer-facing export is `results/semantic/current`. 100/100 cases succeeded, 490 claims were grounded, and independent validation passed with no errors. Historical v1-v3 plans/checkpoints remain immutable failure and compatibility evidence in `results/semantic_archive/`.

Resume a missing/failed batch with the same v4 identity:

```powershell
$env:PYTHONPATH='src'
python -m auditor.semantic run-sem2-batch --plan-dir 'experiments/semantic/rsa_sem2_full_plan_v4' --batch-id batch_0001 --output-root 'results/semantic_archive/rsa_sem2_qwen32b_full_v4/batches' --checkpoint-root 'results/semantic_archive/rsa_sem2_qwen32b_full_v4/checkpoints' --live --resume --retry-failed
```

## Offline MG2 retrieval

Only after restoring every manifest-bound MG2 source artifact:

```bash
python -m auditor.semantic retrieve-evidence \
  --mg2-integration-dir 'results/graph/mg2_unified_multilang_full_v2' \
  --claims-dir 'results/semantic/sem2_qwen14b_anchor_full_claims_v6' \
  --output-dir 'results/semantic/sem2_qwen14b_anchor_full_v6' --top-k 10

python -m auditor.semantic validate-sem2 \
  --run-dir 'results/semantic/sem2_qwen14b_anchor_full_v6' \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip' \
  --mg2-integration-dir 'results/graph/mg2_unified_multilang_full_v2'
```

## Performance and limitations

Reports include selected/completed/pending/failed cases and segments, cache hits, new calls, tokens, latency, retries, fingerprint, and checkpoint path. These are processing metrics, not semantic-quality measures.

SQLite is intended for one local workstation process, not distributed workers. If the endpoint completes a response that never reaches the workstation, one request may repeat because no validated response exists locally. Temperature zero does not guarantee provider-level determinism. Claim accuracy and completeness still require human evaluation.


