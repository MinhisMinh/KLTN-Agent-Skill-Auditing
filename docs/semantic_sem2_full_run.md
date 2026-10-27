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

The inference fingerprint covers model, mock/live mode, temperature, maximum output tokens, maximum segment tokens, prompt identity, and claim schema. Only `SUCCEEDED` segments are reusable. Cached claims are revalidated for schema identity, stable IDs, current document path, exact line bounds, and excerpt hashes. `FAILED` entries are never successes and are reattempted only with `--retry-failed`.

The legacy case table may coexist but is not accepted as v2 cache evidence. Checkpoints contain normalized claims and bounded metrics only—not documents, raw responses, prompts, credentials, endpoints, or tokens. Each segment commits independently, so interruption can lose at most the active request.

## Plan, batch, and merge semantics

`plan-sem2-batches` verifies the explicit case list against the real ZIP/directory inventory, sorts it deterministically, binds dataset and extraction fingerprints, and atomically writes `selected_case_ids.txt`, `batch_NNNN.txt`, and `plan_manifest.json`. `validate-sem2-plan` proves that every selected case occurs exactly once.

Case statuses are `SUCCEEDED`, `FAILED`, `SKIPPED_DOCUMENT_ERROR`, or `LIMIT_EXCEEDED`. A batch is `COMPLETED` only if every planned case succeeds, including valid zero-claim cases. Otherwise it is `PARTIAL` or `FAILED`. Incomplete attempts are placed under `<output-root>/_partial/<batch-id>/<attempt-id>/`; they never replace the final batch. A matching valid final batch returns `ALREADY_COMPLETED` with zero requests.

Progress is printed as content-free JSON to stderr and published as `segment_status.json`. `inspect-sem2-progress` reconstructs current status from the plan, source hashes, and checkpoint.

Validation failures use closed diagnostic codes: `INVALID_JSON`, `INVALID_JSON_SCHEMA`, `INVALID_CLAIM_FIELDS`, `INVALID_ENUM`, `INVALID_SOURCE_SPAN`, `UNGROUNDED_CLAIM_TEXT`, `SENSITIVE_CONTENT_REJECTED`, `MODEL_ID_MISMATCH`, and `OUTPUT_TRUNCATED`. Truncation is reported only when the OpenAI-compatible response explicitly returns `finish_reason=length`; reaching the configured token count alone is insufficient. Checkpoint/progress metadata is bounded to numeric locations/counts, controlled field names, hashes, normalized finish reason, and token counts. Model output, prompts, source content, targets, URLs, and secret values are not stored.

Existing successful segment rows remain reusable. Older failed rows containing only generic `ClaimValidationError` require `--resume --retry-failed`; the retried row is atomically replaced with the granular code. This diagnostic-only change does not alter the prompt, claim schema, inference settings, or plan fingerprint, so the immutable full plan must not be regenerated.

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
export SEMANTIC_LLM_MAX_TOKENS='1024'
export SEMANTIC_LLM_TIMEOUT_SECONDS='180'
export SEMANTIC_LLM_MAX_RETRIES='2'
export SEMANTIC_LLM_MAX_CONCURRENCY='1'
export LANGSMITH_TRACING='false'
```

Never store real credentials or endpoint values in tracked files, plans, logs, or reports.

## Five-case rehearsal

```bash
head -n 5 experiments/semantic/sem2_full_case_ids_v1.txt > experiments/semantic/sem2_live_5_case_ids_v1.txt

python -m auditor.semantic plan-sem2-batches \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip' \
  --case-ids-file 'experiments/semantic/sem2_live_5_case_ids_v1.txt' \
  --batch-size 5 --plan-dir 'experiments/semantic/sem2_qwen14b_5_plan_v1' \
  --model-id 'Qwen/Qwen2.5-Coder-14B-Instruct-AWQ' \
  --max-output-tokens 1024 --max-segment-tokens 5000 --live

python -m auditor.semantic validate-sem2-plan \
  --plan-dir 'experiments/semantic/sem2_qwen14b_5_plan_v1' \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip'

python -m auditor.semantic run-sem2-batch \
  --plan-dir 'experiments/semantic/sem2_qwen14b_5_plan_v1' --batch-id batch_0001 \
  --output-root 'results/semantic/sem2_qwen14b_5_batches_v1' \
  --checkpoint-root 'results/semantic/sem2_checkpoints_v2' \
  --live --resume --retry-failed
```

## Fifty-case rehearsal

```bash
head -n 50 experiments/semantic/sem2_full_case_ids_v1.txt > experiments/semantic/sem2_live_50_case_ids_v1.txt

python -m auditor.semantic plan-sem2-batches \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip' \
  --case-ids-file 'experiments/semantic/sem2_live_50_case_ids_v1.txt' \
  --batch-size 10 --plan-dir 'experiments/semantic/sem2_qwen14b_50_plan_v1' \
  --model-id 'Qwen/Qwen2.5-Coder-14B-Instruct-AWQ' \
  --max-output-tokens 1024 --max-segment-tokens 5000 --live

for batch_file in experiments/semantic/sem2_qwen14b_50_plan_v1/batch_*.txt; do
  batch_id="$(basename "$batch_file" .txt)"
  python -m auditor.semantic run-sem2-batch \
    --plan-dir 'experiments/semantic/sem2_qwen14b_50_plan_v1' --batch-id "$batch_id" \
    --output-root 'results/semantic/sem2_qwen14b_50_batches_v1' \
    --checkpoint-root 'results/semantic/sem2_checkpoints_v2' \
    --live --resume --retry-failed || break
done
```

Validate any completed batch:

```bash
python -m auditor.semantic validate-sem2-batch \
  --plan-dir 'experiments/semantic/sem2_qwen14b_50_plan_v1' \
  --batch-id batch_0001 \
  --run-dir 'results/semantic/sem2_qwen14b_50_batches_v1/batch_0001'
```

## All 5,520 selected cases

The observed local list contains 5,520 unique IDs; the plan validator is authoritative.

```bash
python -m auditor.semantic plan-sem2-batches \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip' \
  --case-ids-file 'experiments/semantic/sem2_full_case_ids_v1.txt' \
  --batch-size 50 --plan-dir 'experiments/semantic/sem2_full_qwen14b_plan_v1' \
  --model-id 'Qwen/Qwen2.5-Coder-14B-Instruct-AWQ' \
  --max-output-tokens 1024 --max-segment-tokens 5000 --live

python -m auditor.semantic validate-sem2-plan \
  --plan-dir 'experiments/semantic/sem2_full_qwen14b_plan_v1' \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip'

for batch_file in experiments/semantic/sem2_full_qwen14b_plan_v1/batch_*.txt; do
  batch_id="$(basename "$batch_file" .txt)"
  python -m auditor.semantic run-sem2-batch \
    --plan-dir 'experiments/semantic/sem2_full_qwen14b_plan_v1' --batch-id "$batch_id" \
    --output-root 'results/semantic/sem2_qwen14b_batches_v1' \
    --checkpoint-root 'results/semantic/sem2_checkpoints_v2' \
    --live --resume --retry-failed || break
done
```

After Kaggle expires, restart it, update only the endpoint/credentials, and rerun the same batch command. Do not change the plan identity. Inspect without inference:

```bash
python -m auditor.semantic inspect-sem2-progress \
  --plan-dir 'experiments/semantic/sem2_full_qwen14b_plan_v1' \
  --batch-id batch_0001 \
  --checkpoint-root 'results/semantic/sem2_checkpoints_v2'
```

For a batch containing older generic `ClaimValidationError` failures, retry it with the same immutable plan and checkpoint namespace:

```bash
PLAN='experiments/semantic/sem2_full_qwen14b_plan_v1'
BATCH_ID='batch_0001'
BATCHES='results/semantic/sem2_qwen14b_batches_v1'
CHECKPOINTS='results/semantic/sem2_checkpoints_v2'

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
  --plan-dir 'experiments/semantic/sem2_full_qwen14b_plan_v1' \
  --batches-root 'results/semantic/sem2_qwen14b_batches_v1' \
  --output-dir 'results/semantic/sem2_qwen14b_full_claims_v1'

python -m auditor.semantic validate-sem2 \
  --run-dir 'results/semantic/sem2_qwen14b_full_claims_v1' \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip'
```

## Offline MG2 retrieval

Only after restoring every manifest-bound MG2 source artifact:

```bash
python -m auditor.semantic retrieve-evidence \
  --mg2-integration-dir 'results/graph/mg2_unified_multilang_full_v2' \
  --claims-dir 'results/semantic/sem2_qwen14b_full_claims_v1' \
  --output-dir 'results/semantic/sem2_qwen14b_full_v1' --top-k 10

python -m auditor.semantic validate-sem2 \
  --run-dir 'results/semantic/sem2_qwen14b_full_v1' \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip' \
  --mg2-integration-dir 'results/graph/mg2_unified_multilang_full_v2'
```

## Performance and limitations

Reports include selected/completed/pending/failed cases and segments, cache hits, new calls, tokens, latency, retries, fingerprint, and checkpoint path. These are processing metrics, not semantic-quality measures.

SQLite is intended for one local workstation process, not distributed workers. If the endpoint completes a response that never reaches the workstation, one request may repeat because no validated response exists locally. Temperature zero does not guarantee provider-level determinism. Claim accuracy and completeness still require human evaluation.
