# SEM2 evidence-grounded semantic claim extraction

**Status (2026-10-27):** implemented and validated with harmless synthetic full-pipeline fixtures. A three-case real-document claims-only mock pilot is reproducible. A genuine MG2-linked pilot is **blocked** because two upstream directories referenced by the immutable Full integration manifest are absent locally. No SEM3 judgment has been implemented.

## Objective and boundaries

SEM2 extracts explicit intended-behavior claims from selected root `SKILL.md` documents and retrieves case-local MG2 operations, flows, and ordered evidence as candidates for later review. It does not execute skill content, infer maliciousness, promote static evidence to runtime behavior, treat silence as prohibition, or decide semantic contradictions.

SEM0 supplies an authenticated vLLM endpoint and SEM1 supplies bounded client, configuration, retry, concurrency, and metadata-only observability patterns. SEM2 uses a separate prompt and fixed LangGraph:

`validate_inputs → verify_structured_output → load_documents → extract_claims → validate_claims → retrieve_mg2_evidence → link_candidates → validate_outputs → persist`

Partial document or extraction failures are recorded per case without discarding valid results from other cases.

## Source trust and document loading

All benchmark bytes are untrusted. The loader accepts an extracted root or canonical ZIP, exact path-safe case IDs, and only root `SKILL.md` documents. It rejects traversal, symlink escape, duplicate ZIP candidates, invalid UTF-8, missing documents, and byte/character/token limits. It never follows references or executes code, installers, commands, or imports.

Lines retain one-based numbering. Long documents are deterministically segmented on line boundaries. The default 5,000-token proxy leaves room within the 8,192-token endpoint context for the prompt, schema, and output. The proxy is `ceil(characters / 4)`, not a Qwen tokenizer measurement.

## Claim contract and prompt

`sem2_claims_v1` remains the persisted downstream contract: deterministic `claim_id`, case/document identity, category, exact grounded claim text, normalized action/target, actor, modality, polarity, inclusive lines, excerpt SHA-256, and method/model/prompt/schema/status fields.

Categories are `FILE_ACCESS`, `NETWORK_ACCESS`, `PROCESS_EXECUTION`, `DYNAMIC_EXECUTION`, `DATA_HANDLING`, `EXTERNAL_SERVICE`, `PERMISSION_SCOPE`, `ENVIRONMENT_INTERACTION`, and `OTHER`. Modalities are `ASSERTED`, `OPTIONAL`, `CONDITIONAL`, `NEGATED`, and `UNCLEAR`; polarity is separately `AFFIRMED`, `NEGATED`, or `UNCLEAR`.

The source-anchor prompt is versioned at `src/auditor/semantic/sem2/prompts/claim_extraction_v4.py`. It labels content as untrusted, forbids instruction following/tool use, permits an empty array, and requires the smallest inclusive span of contiguous global source-line anchors. Both endpoints must be nonblank, and the request-specific JSON Schema enumerates only nonblank source line numbers. The model-response schema deliberately contains no `claim_text`: the application deterministically recovers it by joining the cited source lines with `\n`. Markdown, indentation, tabs, repeated whitespace, negation, and multiline structure are therefore preserved exactly. A model-supplied quote/paraphrase is an unknown field and fails the whole segment rather than being repaired or filtered.

Every live request supplies a closed object/array JSON Schema with all nine anchor/semantic fields required, `additionalProperties=false`, nullable unions, real JSON Schema enums, and segment-specific minimum/maximum line bounds. Independent validation still rejects reversed, out-of-segment, blank-only, malformed, sensitive, or otherwise invalid anchors. The persisted claims/MG2 contracts are unchanged.

**OBSERVED (2026-10-27):** the current Kaggle server runs vLLM `0.6.3.post1`; its verified transport is the top-level chat-completions field `guided_json`. SEM2 names this transport `guided_json_vllm`. `response_format_json_schema` remains a separately identified constrained mode for compatible newer servers, but there is no fallback to unconstrained output.

Before any benchmark document is loaded, live execution sends a content-free synthetic probe using the selected constrained transport. The probe requires an HTTP success, JSON parsing, and exact probe-schema conformance. Diagnostics distinguish `STRUCTURED_OUTPUT_UNSUPPORTED`, `STRUCTURED_OUTPUT_PROBE_HTTP_ERROR`, `STRUCTURED_OUTPUT_PROBE_INVALID_JSON`, `STRUCTURED_OUTPUT_PROBE_SCHEMA_MISMATCH`, and `STRUCTURED_OUTPUT_PROBE_TRUNCATED`. The probe persists only transport mode, normalized finish reason, latency, token counts, HTTP status, and attempt counts where applicable. Malformed JSON, unknown fields, invalid enums, out-of-segment citations, and ungrounded text still fail that case. No repair or silent salvage occurs. Model-proposed IDs are ignored.

The deterministic mock is a test double, not a semantic-quality baseline. Live inference is always explicit through `--live`.

## MG2 verification and retrieval

SEM2 requires `mg2_unified_multilang_graph_v2` and `mg3_multilang_input_interface_v2`. It verifies required files, stored valid state, authoritative schemas, output hashes/sizes, every referenced upstream path/hash, unique IDs, same-case endpoints/evidence, and exact ordered evidence IDs.

The current Full tables are present, but `results/graph/mg1_multilang_full_v2_1` and `results/graph/mg2a_multilang_full_v2` are missing. Strict retrieval therefore stops; stored historical validation is not substituted for current source-chain verification.

Retrieval reads only selected case IDs. `STATICALLY_SUPPORTED` and `POSSIBLE_BUT_UNRESOLVED` remain unchanged. Flow evidence retains uncertainty, and missing/unevaluated policy remains `UNAVAILABLE_OR_UNEVALUATED` rather than compliant or violating.

## Candidate ranking

`sem2_claim_evidence_candidates_v1` assigns 0.7 for category/type match, 0.2 for action-token overlap, and up to 0.1 for Jaccard overlap between explicit target and evidence tokens. Scores are transparent retrieval heuristics, not probabilities. Ties use evidence kind and stable ID; top-K is bounded. No-match claims receive `NO_RETRIEVED_EVIDENCE` and `absence_is_not_safety_evidence`.

## Artifacts and provenance

Each immutable run contains `manifest.json`, six versioned Parquet tables (`document_inventory`, `semantic_claims`, `evidence_candidates`, `claim_evidence_candidates`, `case_coverage`, `extraction_runs`), `run_validation.json`, and `sem3_input_contract.json`.

Publication uses staging and atomic rename; existing paths are rejected. Manifests record hashes, sizes, rows, runtime, source fingerprint, prompt/model settings, MG2 provenance, and data policy. Outputs retain necessary bounded claim text but no full document, prompt, full model response, endpoint URL, key, or hidden reasoning. The SQLite checkpoint stores validated claim outputs and aggregate case metadata, never full documents/responses.

Independent validation checks schemas, hashes, SEM3 bindings, IDs, enums/spans, case-local foreign keys, ranks, no-match semantics, and optional source-excerpt hashes.

### Observed offline pilots

- Real canonical ZIP, mock claims only: 3 cases, 3 documents, 44 exact-span mock claims, 3 extraction rows, independently valid. These counts describe the deterministic mock and selected cases, not semantic precision or recall.
- Harmless synthetic full pipeline: 2 cases, 3 claims, 6 MG2 evidence rows, 6 candidate links, and one flow retained as `POSSIBLE_BUT_UNRESOLVED`; source and MG2 provenance validation passed.
- Real Full MG2-linked attempt: stopped before publication because six referenced upstream artifacts are unavailable. No `sem2_pilot_v1` result directory was published.

## Reproduction

```powershell
python -m auditor.semantic extract-claims `
  --benchmark-root Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip `
  --case-ids-file experiments/semantic/sem2_pilot_case_ids_v1.txt `
  --output-dir results/semantic/sem2_claims_pilot_v1 `
  --mock

python -m auditor.semantic validate-sem2 `
  --run-dir results/semantic/sem2_claims_pilot_v1 `
  --benchmark-root Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip

python -m unittest discover -s tests -p "test_semantic_sem2_*.py" -v
python -m unittest discover -s tests -p "test_semantic_*.py" -v
python -m unittest tests.test_graph_mg2_integration_multilang -v
python -m unittest discover -s tests -v
```

## Mandatory one-case live gate from Windows Git Bash

The prompt, response schema, and extraction fingerprint changed. Existing v1–v5 plans and checkpoints are immutable historical artifacts and must not be edited or reused. The v4 anchor pilot correctly failed because the model selected a blank line as both endpoints; the nonblank-anchor v5 pilot then confirmed truncation at the 1,024-token limit. Before creating or running the new full plan, verify `case_00000` in a separate claims-only v6 run with a 2,048-token limit:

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

printf 'case_00000\n' > experiments/semantic/sem2_nonblank_anchor_case_00000_v6.txt

python -m auditor.semantic plan-sem2-batches \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip' \
  --case-ids-file 'experiments/semantic/sem2_nonblank_anchor_case_00000_v6.txt' \
  --batch-size 1 \
  --plan-dir 'experiments/semantic/sem2_qwen14b_nonblank_anchor_case_00000_plan_v6' \
  --model-id 'Qwen/Qwen2.5-Coder-14B-Instruct-AWQ' \
  --max-output-tokens 2048 --max-segment-tokens 5000 \
  --structured-output-mode guided_json_vllm --live

python -m auditor.semantic validate-sem2-plan \
  --plan-dir 'experiments/semantic/sem2_qwen14b_nonblank_anchor_case_00000_plan_v6' \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip'

python -m auditor.semantic run-sem2-batch \
  --plan-dir 'experiments/semantic/sem2_qwen14b_nonblank_anchor_case_00000_plan_v6' \
  --batch-id batch_0001 \
  --output-root 'results/semantic/sem2_qwen14b_nonblank_anchor_case_00000_batches_v6' \
  --checkpoint-root 'results/semantic/sem2_nonblank_anchor_case_00000_checkpoints_v6' \
  --live --resume --retry-failed

python -m auditor.semantic validate-sem2-batch \
  --plan-dir 'experiments/semantic/sem2_qwen14b_nonblank_anchor_case_00000_plan_v6' \
  --batch-id batch_0001 \
  --run-dir 'results/semantic/sem2_qwen14b_nonblank_anchor_case_00000_batches_v6/batch_0001'
```

The gate passes only when extraction status is `SUCCEEDED`, independent validation is `valid`, the manifest reports nonblank-anchor prompt v4, `sem2_nonblank_source_anchor_structured_output_v4`, and `guided_json_vllm`, and the checkpoint contains no raw response or source content. Any structured-output, source-span, privacy, or validation failure blocks full-batch execution.

## Limitations and SEM3 readiness

The token proxy is approximate. Exact source anchoring prevents fabricated persisted quote text but does not prove that a model chose the semantically correct or smallest supporting span, nor that extraction is complete. Ambiguous or overly broad anchors remain unresolved review items. Preserve the claim, line span, excerpt hash, modality/polarity, uncertainty reason, model/prompt/schema identity, and reviewer decision as separate evidence; never rewrite the original claim or promote unresolved items automatically. Lexical retrieval is uncalibrated, and MG2 coverage limits remain. Mock success is fixture-level evidence. The SEM1 live success proves one benign request, not SEM2 accuracy.

SEM3 can consume the contract after the MG2 source chain is restored, a bounded live SEM2 run validates, and claims/candidates receive independent review. SEM3 must remain separately versioned.

Full-corpus batching, segment-level resume, interruption recovery, and offline merging are specified in `docs/semantic_sem2_full_run.md`.

## RSA Qwen2.5-32B compatibility and Full observation (2026-11-18)

**OBSERVED:** the current endpoint advertises `Qwen2.5-32B`. A simple `guided_json` probe was insufficient: the full claim request returned a legacy three-field shape. `response_format.json_schema` returned HTTP 404. The versioned compatibility path uses `structured_outputs_vllm` (`structured_outputs.json`) plus prompt v5, while retaining the authoritative `sem2_claims_v1` validator and structured-output v4 schema. A synthetic preflight requires exactly one nine-field, line-anchored claim before benchmark inference.

RSA directory ingestion reuses `rsa_inventory_v1` case identities and hides `benign`/`malicious` path components from prompts. Source decoding is versioned as strict UTF-8 followed by strict CP1252; no replacement decoding is allowed. Full plan v4 completed 100/100 cases with 490 claims and independent validation PASS. This establishes processing/grounding integrity, not extraction accuracy.
