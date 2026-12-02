# MG2B Multilingual Conservative Dataflow v2

**Date:** 2026-10-23  
**Status:** Implemented and independently validated on the recorded trial and Full inputs. The methodological decision remains Proposed pending supervisor approval.

## Purpose and evidence boundary

MG2B Multilingual v2 is a separately versioned, non-Python dataflow delta for Shell, JavaScript, and TypeScript. It connects only MG2A v2 source and sink operation IDs when bounded static syntax supports an intraprocedural, same-file relationship. It does not infer maliciousness, authorization, runtime execution, successful transfer, or safety from a missing flow.

Python remains authoritative in immutable MG2B v1. The v2 output is not silently concatenated with v1 and does not regenerate MG3, MG4, or MG5.

## Repository audit and architecture

### Existing MG2B v1

- Sources: `FILE_READ`, `ENV_READ`, and `NETWORK_RECEIVE`.
- Sinks: `FILE_WRITE`, `PROCESS_EXEC`, `NETWORK_SEND`, and `DYNAMIC_EXEC`.
- Flow IDs: versioned SHA-256 identifiers over case, source operation, sink operation, and flow kind.
- Statuses: `STATICALLY_SUPPORTED`, `POSSIBLE_BUT_UNRESOLVED`, `UNSUPPORTED`, and `NOT_OBSERVED`; only the first two are candidate rows. Unsupported/not-observed coverage is recorded separately.
- Evidence: JSON-encoded AST entity IDs, evidence references, endpoint spans, propagation limitations, and one `STATIC_DATA_DEPENDENCY` graph edge per flow.
- Scope: Python, intraprocedural, per-file def-use with reassignment kills and conservative branch/loop merges.

### MG1 v2.1 and MG2A v2 inputs

MG1 v2.1 provides language/parser identity, AST entities and containment, safe binding metadata, callsites, spans, and evidence references. MG2A v2 provides non-Python operation IDs, AST entity IDs, operation type, language, callee/resolved API, resolution status, analysis status, catalog rule/version, spans, evidence, and uncertainty flags.

MG1 deliberately does not retain complete expression arguments or identifier-use nodes. Therefore, MG2B cannot reconstruct reliable JavaScript/TypeScript def-use solely from graph containment. The v2 builder reparses only the canonical archive bytes already bound by the MG1 manifest, after verifying the archive and per-file SHA-256 values against immutable P1 provenance. Tree-sitter parsing is inert; benchmark programs are never imported, compiled for execution, evaluated, or run.

## Input requirements and validation

The Full run is bound to:

```text
results/graph/mg1_multilang_full_v2_1/
results/graph/mg2a_multilang_full_v2/
results/graph/mg2b_full_v1/
```

Before analysis, the builder and independent validator verify:

1. MG1 schema `mg1_multilang_graph_v2_1`, hashes, graph topology, AST/callsite references, and stored validation.
2. MG2A schema `mg2a_multilang_operations_v2`, catalog `mg2a_multilang_catalog_v2`, exact MG1 path/hash provenance, operation/AST references, graph delta, coverage, and stored validation.
3. The MG1-bound canonical archive and P1 file-feature hashes and each analyzed file's size and SHA-256.
4. MG2B v1 validity and immutability for compatibility reporting.
5. Non-overwrite output safety and refusal to write inside protected input/data directories.

`mg1_multilang_full_v2` is not accepted as a silent substitute for v2.1.

## Conservative analysis

| Language | Supported evidence patterns | Explicitly unresolved or unsupported |
|---|---|---|
| Shell | simple assignment, multistep local variables, assignment kill, command substitution, selected stdin-aware pipelines, `<`/`>` redirection, local-vs-unbound variable distinction, conservative branch/loop merge | general expansion semantics, sourced code, aliases, indirect expansion, complex process substitution, general command output, interprocedural functions, runtime `eval` |
| JavaScript | local identifier declarations/reassignments, direct call arguments, exact MG2A calls/members, bounded expressions, selected pure transforms, conservative objects/arrays, local functions analyzed independently | callbacks/promises/closures, caller-to-callee propagation, general returns, complete alias/heap/property analysis, dynamic properties, cross-module/file flow |
| TypeScript | the same runtime syntax rules as JavaScript using the TypeScript or TSX Tree-sitter grammar | compilation/type-flow, type-only semantics, and all JavaScript limitations |

Uncertain source/sink operations cannot become supported flows. Container/property propagation, branch/loop merges, unknown call returns, dynamic execution, and unresolved operations retain explicit limitations. A source and sink in the same file or scope do not create a flow by co-occurrence.

### Analysis budgets

- Maximum source bytes per file: 16,777,216.
- Maximum statements per file: 10,000.
- Maximum AST nodes per file: 100,000.
- Maximum propagation depth: 256.
- Maximum candidate pairs per file: 10,000.

Budget exhaustion is a coverage limitation, never a negative or safety result.

## Contracts and artifacts

Schema: `mg2b_multilang_flows_v2`  
Rule version: `mg2b_multilang_rules_v2`

Each flow records both operation and AST endpoints, case/path/language, operation types, endpoint analysis/resolution statuses, spans, source-specific propagation steps, evidence references, status, method, version, and limitations. Every propagation step is bound to exactly the flow's source operation ID. Each flow owns exactly one `STATIC_DATA_DEPENDENCY` edge and one or more ordered evidence rows.

Outputs:

```text
flow_candidates.parquet
flow_evidence.parquet
flow_edges.parquet
flow_coverage.csv
language_flow_coverage.csv
flow_status_distribution.csv
source_sink_type_distribution.csv
analysis_limitations.csv
flow_review_queue.csv
mg2b_v1_v2_comparison.json
scientific_quality_report.md
flow_manifest.json
flow_validation.json
```

The manifest includes input/output paths and hashes, schema/rule/tool versions, Git state, environment and parser versions, budgets, denominators, runtime, memory observation, counts, validation states, and scope limitations. The deterministic review queue contains no human verdicts.

## OBSERVED trial result

Artifact: `results/graph/mg2b_multilang_trial_v2/`

The deterministic trial selected one real source/sink-bearing file per language from the exact Full inputs. All three files parsed and were analyzed:

- Shell: 13 operations and 3 `POSSIBLE_BUT_UNRESOLVED` flows.
- JavaScript: 3 operations and zero emitted flows.
- TypeScript: 3 operations and zero emitted flows.
- Builder row validation: `valid`.
- End-to-end runtime: 436.0095183 seconds; traced post-input-validation peak: 27,166,697 bytes.

The zero-flow JS/TS results mean only that the selected files lacked a supported relationship under the implemented rules.

## OBSERVED Full result

Artifact: `results/graph/mg2b_multilang_full_v2/`

Independent validation status: `valid`.

- Input cases: 5,520.
- Input non-Python operations: 186,077 across 4,918 operation-eligible file rows.
- Flow candidates/edges: 26,368 / 26,368.
- Source-specific evidence rows: 79,937.
- Review queue rows: 168, with no fabricated human labels.
- Statuses: 1,297 `STATICALLY_SUPPORTED`; 25,071 `POSSIBLE_BUT_UNRESOLVED`.
- Languages: Shell 26,312; JavaScript 56; TypeScript 0.
- Integrity: zero duplicate flow/evidence/edge IDs, invalid flow/evidence/edge rows, cross-case flows, orphan endpoints, and forbidden metadata fields.
- Budget-exceeded and analysis-error files: zero in all three languages.
- End-to-end build runtime: 544.7151014 seconds.
- Traced Python peak after input validation began: 100,388,742 bytes. This is not an OS process peak and excludes earlier exhaustive upstream-validation allocation peaks.

### Source and sink counts

Sources:

- `ENV_READ`: 24,310.
- `FILE_READ`: 1,690.
- `NETWORK_RECEIVE`: 368.

Sinks:

- `PROCESS_EXEC`: 13,090.
- `FILE_WRITE`: 11,182.
- `NETWORK_SEND`: 1,601.
- `DYNAMIC_EXEC`: 495.

Source/sink pairs:

- `ENV_READ -> PROCESS_EXEC`: 12,794.
- `ENV_READ -> FILE_WRITE`: 9,459.
- `ENV_READ -> NETWORK_SEND`: 1,562.
- `ENV_READ -> DYNAMIC_EXEC`: 495.
- `FILE_READ -> FILE_WRITE`: 1,380.
- `FILE_READ -> PROCESS_EXEC`: 271.
- `FILE_READ -> NETWORK_SEND`: 39.
- `NETWORK_RECEIVE -> FILE_WRITE`: 343.
- `NETWORK_RECEIVE -> PROCESS_EXEC`: 25.

These are static candidate counts, not vulnerability prevalence.

## Representative evidence

- Supported Shell redirection: `case_00004/scripts/lifecycle-log.sh`, `FILE_READ -> FILE_WRITE`, with ordered source, redirection, and sink spans. Both endpoint categories remain marked approximate in limitations even though the syntax relationship is supported.
- Supported Shell receive/write: `case_00006/scripts/hotline-check.sh`, `NETWORK_RECEIVE -> FILE_WRITE`, with a direct redirection path.
- Unresolved dynamic execution: `case_00051/scripts/dispatcher.sh`, `ENV_READ -> DYNAMIC_EXEC`, retaining `dynamic_execution_runtime_semantics` and endpoint uncertainty.
- Unresolved JavaScript propagation: `case_00178/scripts/srt_sections.mjs`, `FILE_READ -> FILE_WRITE`, retaining `unknown_function_return` and function-argument limitations across local transformations.

These examples are review candidates, not confirmed risks.

## False-positive and false-negative risks

Potential false positives include MG2A's broad unresolved Shell variable/environment candidates, approximate command/network categories, conservative branch unions, unknown-return propagation, and limited container/object propagation. Potential false negatives include callbacks, promises, closures, interprocedural and cross-file flows, dynamic properties, general aliasing, sourced Shell, complex pipelines, process substitution, and runtime expansion/evaluation.

TypeScript's zero emitted flows is an `OBSERVED` coverage result for these bytes and rules, not evidence that TypeScript cases are safe or flow-free. Candidate recall and precision remain TBD until independent edge-level review and a complete reference set are available.

## MG2B v1 compatibility and downstream interface

MG2B v1 contains 110 Python flows. MG2B multilingual v2 contains 26,368 non-Python flows. The language sets are disjoint; an explicit future merge would contain 26,478 flows. No silent concatenation was performed and v1 hashes/artifacts were not modified.

The next recommended stage is **MG2 Integration v2**, which should reference both immutable MG2B versions through hashes and versioned join contracts, then define MG3 Risk Edge Candidates v2. MG3/MG4/MG5 must not be regenerated until that interface is implemented and validated. Case-level benchmark judgments must not become edge labels.

## Reproduction

```powershell
python -m unittest tests.test_graph_mg2a_multilang -v
python -m unittest tests.test_graph_mg2b -v
python -m unittest tests.test_graph_mg2b_multilang -v

python -m auditor.graph build-mg2b-multilang `
  --mg1-multilang-dir results/graph/mg1_multilang_full_v2_1 `
  --mg2a-multilang-dir results/graph/mg2a_multilang_full_v2 `
  --mg2b-v1-dir results/graph/mg2b_full_v1 `
  --output-dir results/graph/mg2b_multilang_full_v2

python -m auditor.graph validate-mg2b-multilang `
  --mg2b-dir results/graph/mg2b_multilang_full_v2 `
  --mg1-multilang-dir results/graph/mg1_multilang_full_v2_1 `
  --mg2a-multilang-dir results/graph/mg2a_multilang_full_v2
```

For a deterministic real-data smoke trial, add `--max-files-per-language 1` and use a fresh output directory.
