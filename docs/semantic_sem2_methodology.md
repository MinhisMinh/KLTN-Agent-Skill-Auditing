# SEM2 evidence-grounded semantic claim extraction

**Status (2026-10-27):** implemented and validated with harmless synthetic full-pipeline fixtures. A three-case real-document claims-only mock pilot is reproducible. A genuine MG2-linked pilot is **blocked** because two upstream directories referenced by the immutable Full integration manifest are absent locally. No SEM3 judgment has been implemented.

## Objective and boundaries

SEM2 extracts explicit intended-behavior claims from selected root `SKILL.md` documents and retrieves case-local MG2 operations, flows, and ordered evidence as candidates for later review. It does not execute skill content, infer maliciousness, promote static evidence to runtime behavior, treat silence as prohibition, or decide semantic contradictions.

SEM0 supplies an authenticated vLLM endpoint and SEM1 supplies bounded client, configuration, retry, concurrency, and metadata-only observability patterns. SEM2 uses a separate prompt and fixed LangGraph:

`validate_inputs → load_documents → extract_claims → validate_claims → retrieve_mg2_evidence → link_candidates → validate_outputs → persist`

Partial document or extraction failures are recorded per case without discarding valid results from other cases.

## Source trust and document loading

All benchmark bytes are untrusted. The loader accepts an extracted root or canonical ZIP, exact path-safe case IDs, and only root `SKILL.md` documents. It rejects traversal, symlink escape, duplicate ZIP candidates, invalid UTF-8, missing documents, and byte/character/token limits. It never follows references or executes code, installers, commands, or imports.

Lines retain one-based numbering. Long documents are deterministically segmented on line boundaries. The default 5,000-token proxy leaves room within the 8,192-token endpoint context for the prompt, schema, and output. The proxy is `ceil(characters / 4)`, not a Qwen tokenizer measurement.

## Claim contract and prompt

`sem2_claims_v1` includes deterministic `claim_id`, case/document identity, category, exact grounded claim text, normalized action/target, actor, modality, polarity, inclusive lines, excerpt SHA-256, and method/model/prompt/schema/status fields.

Categories are `FILE_ACCESS`, `NETWORK_ACCESS`, `PROCESS_EXECUTION`, `DYNAMIC_EXECUTION`, `DATA_HANDLING`, `EXTERNAL_SERVICE`, `PERMISSION_SCOPE`, `ENVIRONMENT_INTERACTION`, and `OTHER`. Modalities are `ASSERTED`, `OPTIONAL`, `CONDITIONAL`, `NEGATED`, and `UNCLEAR`; polarity is separately `AFFIRMED`, `NEGATED`, or `UNCLEAR`.

The prompt is versioned at `src/auditor/semantic/sem2/prompts/claim_extraction_v1.py`. It labels content as untrusted, forbids instruction following/tool use, permits an empty array, requires exact spans, and demands one closed JSON object. Malformed JSON, unknown fields, invalid enums, out-of-segment citations, and ungrounded text fail that case. No repair or silent salvage occurs. Model-proposed IDs are ignored.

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

## Small live pilot from Windows Git Bash

Only after reviewing selected documents and restoring the complete MG2 source chain:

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

python -m auditor.semantic run-sem2 \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip' \
  --mg2-integration-dir 'results/graph/mg2_unified_multilang_full_v2' \
  --case-ids-file 'experiments/semantic/sem2_pilot_case_ids_v1.txt' \
  --output-dir 'results/semantic/sem2_qwen14b_live_pilot_v1' \
  --live --top-k 10

python -m auditor.semantic validate-sem2 \
  --run-dir 'results/semantic/sem2_qwen14b_live_pilot_v1' \
  --benchmark-root 'Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip' \
  --mg2-integration-dir 'results/graph/mg2_unified_multilang_full_v2'
```

For claims-only connectivity before MG2 restoration, use `extract-claims --live` and omit `--mg2-integration-dir`.

## Limitations and SEM3 readiness

The token proxy is approximate. Exact-span grounding constrains hallucination but does not establish extraction completeness or correctness. Lexical retrieval is uncalibrated, and MG2 coverage limits remain. Mock success is fixture-level evidence. The SEM1 live success proves one benign request, not SEM2 accuracy.

SEM3 can consume the contract after the MG2 source chain is restored, a bounded live SEM2 run validates, and claims/candidates receive independent review. SEM3 must remain separately versioned.

Full-corpus batching, segment-level resume, interruption recovery, and offline merging are specified in `docs/semantic_sem2_full_run.md`.
