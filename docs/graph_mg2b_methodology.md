# MG2B Conservative Static Dataflow Methodology

**Date:** 2026-10-20  
**Status:** Implemented intraprocedural Python def-use candidates; no runtime, maliciousness, exfiltration-success, or risk-edge claim.

## Purpose and interpretation boundary

MG2B links an MG2A source operation to an MG2A sink operation only when inert Python AST analysis finds an actual expression/variable dependency inside the same file and lexical scope. Operation co-occurrence is never sufficient.

For example, `data = Path(...).read_text(); requests.post(..., data=data)` supports a static dependency. Conversely, `secret = Path(...).read_text(); requests.post(..., data="hello")` produces no flow. `NOT_OBSERVED` means only that the supported analysis found no path; it is not proof of safety.

## Source and sink definitions

MG2B v1 treats these MG2A operations as sources:

- `FILE_READ`
- `ENV_READ`
- `NETWORK_RECEIVE`

It treats these operations as sinks:

- `FILE_WRITE`
- `PROCESS_EXEC`
- `NETWORK_SEND`
- `DYNAMIC_EXEC`

These are static taxonomy roles. In particular, network direction remains the approximate MG2A API category and does not prove transfer direction or success.

## Inputs and integrity checks

The builder reads `operations.parquet`, MG2A coverage/manifest/validation, projected P1 file metadata, and selected immutable ZIP members. It verifies:

- MG2A schema and stored validation status;
- MG2A operations hash against its manifest;
- archive and P1 file-table hashes against MG2A provenance;
- each selected member's size and SHA-256 against P1.

Python text is parsed with `ast.parse`; benchmark code is never imported or executed. Benchmark labels, sources, families, review data, and split assignments are not loaded.

## Analysis algorithm

Analysis is per file and per lexical module/function/class scope:

1. Index MG2A operations by exact AST call span.
2. Traverse statements in source order with an environment mapping local names to source-operation dependencies.
3. Evaluate call arguments recursively. A source call returns its source identity. A sink creates a flow only for source identities present in its argument value.
4. Replace prior values on simple reassignment, preventing stale definitions from reaching later sinks.
5. Propagate dependencies through simple assignments, lists, tuples, sets, dictionaries, binary expressions, formatted strings, and direct nested arguments.
6. Add assignment spans to the evidence path. Source and sink MG1 Call IDs are retained in `supporting_ast_entity_ids`; intermediate non-retained AST evidence is represented by file-hash and line-span references.
7. Analyze function bodies independently. Parameters have unresolved origins; callers are not followed into callees.
8. Merge branch states. If a source definition is path-dependent, downstream flows become `POSSIBLE_BUT_UNRESOLVED`.
9. Analyze one conservative loop-body pass and merge it with the zero-iteration state; loop-carried downstream paths are uncertain.

Unknown call return propagation, attribute/subscript projections, short-circuit expressions, conditional expressions, exception paths, and supported-but-imprecise constructs retain limitations and downgrade affected flows where a dependency remains traceable. Container/attribute mutation and unsupported destructuring never create a flow merely from nearby operations.

## Flow statuses

- `STATICALLY_SUPPORTED`: supported local def-use evidence reaches the sink.
- `POSSIBLE_BUT_UNRESOLVED`: a dependency remains, but branch, loop, call-return, operation-resolution, or similar uncertainty affects it.
- `UNSUPPORTED`: reserved for a source/sink relationship whose dependency is identified but cannot be represented by the supported method. V1 reports most unsupported constructs in coverage instead of manufacturing such rows.
- `NOT_OBSERVED`: reported at coverage/scope level when no supported flow is found; never interpreted as safety.

All v1 flow rows use `LOCAL_DEF_USE`. A flow is not a malicious label and is not evidence that either operation ran.

## Budgets and failure semantics

The CLI bounds source bytes, statements per scope, and flows per file. If a file exceeds a budget, its partial flows are discarded and `budget_exceeded_file_count` increases. Syntax/hash disagreement for a P1-parsed file is a hard integrity failure. Unsupported constructs are counted explicitly.

MG2B analyzes only Python files containing at least one MG2A operation. Files without operations cannot form an MG2B source-to-sink edge and remain represented through per-case coverage.

## Outputs

- `dataflow_candidates.parquet`: required flow contract with stable ID, endpoints, status, kind, evidence path, spans, method, limitations, and schema version.
- `dataflow_edges.parquet`: compact `STATIC_DATA_DEPENDENCY` graph-edge delta referencing MG2A Operation nodes.
- `dataflow_coverage.csv`: per-case operation/source/sink, analyzed-file, budget, unsupported, flow-status, and not-observed counts.
- `dataflow_manifest.json`: input/output hashes, environment, budgets, counts, and interpretation boundaries.
- `dataflow_validation.json`: uniqueness, endpoint, source/sink role, case/file isolation, evidence JSON, leakage, topology, and count checks.

MG0, MG1, and MG2A artifacts are not copied or overwritten.

## Reproducibility

```powershell
python -m unittest tests.test_graph_mg2b -v

python -m auditor.graph build-mg2b `
  --mg2a-dir results/graph/mg2a_pilot_003 `
  --p1-dir results/eda/skilltrustbench_v1_0_p1_static_v1 `
  --archive-path Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip `
  --output-dir results/graph/mg2b_pilot_001

python -m auditor.graph validate-mg2b `
  --mg2b-dir results/graph/mg2b_pilot_001 `
  --mg2a-dir results/graph/mg2a_pilot_003
```

## Limitations and MG2C/MG3 compatibility

V1 is Python-only, intraprocedural, per-file, name-based, flow-insensitive across exception semantics, and deliberately lacks alias, heap, object-field, interprocedural, cross-file, and runtime analysis. Unknown library functions may propagate argument dependencies to their return only as unresolved. A flow can therefore have false positives or false negatives and must be reviewed with its limitations.

MG2C may assess the endpoint operations independently against trusted policy. MG3 may consume the compact source-operation to sink-operation edges as evidence, but must not treat them as edge-level malicious ground truth.
