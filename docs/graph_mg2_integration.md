# MG2 Checkpoint D Integration and MG3 Interface

**Date:** 2026-10-20  
**Status:** Implemented and validated on the deterministic 10-case pilot; full-corpus execution and benchmark policy binding remain TBD.

## Outcome and evidence boundary

Checkpoint D validates the complete `MG1 -> MG2A -> MG2B -> MG2C` evidence chain and publishes `mg3_input_interface_v1`. The integration output is a compact index and contract: it references hashed upstream Parquet tables and does not copy MG1 or the MG2 deltas.

The interface contains static operations, conservative intraprocedural dependencies, and trusted-policy assessments. It contains no runtime observations, benchmark malicious labels, or predicted risk edges. A policy conflict is not malicious intent; a missing flow is not safety evidence.

## Validation algorithm

`integrate-mg2` performs these checks before writing output:

1. Revalidate MG2A against the exact MG1 nodes and revalidate MG2B/MG2C against the exact operation table.
2. Verify every declared artifact hash, size, schema version, stored validation state, and task-policy binding.
3. Verify the MG2A operations and manifest hashes consumed by MG2B and MG2C, and the MG2B flow and manifest hashes consumed by MG2C.
4. Require identical selected case sets and operation counts in all three case-level coverage tables.
5. Check global MG2 delta node/edge uniqueness, namespace separation, contracted edge types, nonempty evidence references, endpoint existence, and case locality.
6. Emit a joined case-level coverage table and a machine-readable MG3 contract only after every check passes.

`validate-mg2` repeats source-stage and cross-stage checks, validates integration artifact hashes, and compares the stored report and coverage rows with freshly derived values.

## Stable MG3 input contract

`mg3_input_contract.json` records, for every input table:

- absolute path, SHA-256, byte size, and row count;
- Arrow field names, types, and nullability;
- primary key and artifact role;
- versioned join contracts from AST entities through operations, flows, and assessments;
- allowed MG2 node/edge types and interpretation constraints.

MG3 consumers must verify the contract and hashes before reading tables. They must preserve `UNRESOLVED`, `POSSIBLE_BUT_UNRESOLVED`, and `NOT_OBSERVED` rather than coercing them to negative evidence. Any learned or rule-based risk edge belongs to a separately versioned MG3 output and cannot be written back as MG2 evidence.

## OBSERVED pilot result

The deterministic sorted-prefix pilot covers 10 cases. End-to-end validation is `valid` with:

- 27 operations: 8 `DYNAMIC_EXEC`, 6 `FILE_READ`, 9 `FILE_WRITE`, 2 `NETWORK_RECEIVE`, and 2 `PROCESS_EXEC`;
- 25 statically resolved and 2 approximate network-category operations;
- 0 emitted dataflow candidates, 203 unsupported-construct occurrences, and 53 scopes with no observed supported flow;
- 27 no-policy assessments, all `UNRESOLVED` with `NOT_EVALUATED` targets;
- 54 delta nodes and 54 delta edges, with zero duplicate IDs and zero cross-case edges.

The zero-flow result is a pilot coverage observation, not evidence of no runtime source-to-sink behavior. The selected prefix is a smoke test, not a representative sample. Because no approved benchmark task policy was supplied, policy precision or conflict prevalence is not measurable in this run.

Storage recorded by the integration manifest is 144,273,253 bytes for the referenced MG1 directory, 28,746 bytes for MG2A, 7,238 bytes for MG2B, 29,229 bytes for MG2C, and 19,441 bytes for integration outputs excluding their manifest. Integration construction, including full MG1 endpoint validation, took 21.554747 seconds on the recorded Windows/Python 3.12/PyArrow 21 environment. These are single-run engineering observations, not benchmark performance estimates.

## Synthetic correctness evidence

The full local suite completed 79/79 tests. MG2-specific harmless fixtures exercise operation aliases, modes, shadowing, dynamic calls, malformed Python, direct and multistep flows, negative co-occurrence, reassignment kills, uncertain branch/loop/receiver propagation, unsupported mutation, policy allow/deny/unresolved behavior, provenance mismatch, case isolation, and artifact tampering.

All asserted fixture outcomes passed. This verifies the implemented contracts for those reviewed examples; it is not a statistically estimated precision, recall, or false-positive rate. The adjudicated-corpus protocol needed for those estimates is specified in `docs/graph_mg2_evaluation_plan.md`.

## Reproduction

```powershell
python -m unittest discover -s tests -v

python -m auditor.graph integrate-mg2 `
  --mg1-dir results/graph/mg1_full_v1 `
  --mg2a-dir results/graph/mg2a_pilot_003 `
  --mg2b-dir results/graph/mg2b_pilot_001 `
  --mg2c-dir results/graph/mg2c_pilot_no_policy_001 `
  --output-dir results/graph/mg2_integration_pilot_001

python -m auditor.graph validate-mg2 `
  --integration-dir results/graph/mg2_integration_pilot_001
```

Use `--policy-file` on both commands only for an independently approved policy already used to build MG2C.

## Remaining limitations and next step

This `mg3_input_interface_v1` integration artifact remains Python-only and unchanged. A separate non-Python MG2A/MG2B v2 delta is now available and independently validated, but it is not silently part of this v1 interface. The multilingual stage remains intraprocedural, per-file, and purely static; it does not establish runtime behavior, authorization, or risk.

The next recommended action is MG2 Integration v2, binding Python v1 and non-Python v2 artifacts through explicit hashes, schemas, and disjoint-language joins before any MG3 v2 regeneration. An independently reviewed edge-level reference set and approved task-policy bindings remain required for evaluation and policy claims.

## MG2 Integration v2 multilingual contract

**Date:** 2026-10-24
**Status:** Implemented; Full build and independent 23-check validation complete.

`mg2_unified_multilang_graph_v2` preserves the v1 interface above and adds a separate multilingual integration path. It does not modify MG1, MG2A, MG2B, MG2C, or MG3 v1. The build command validates and binds these exact inputs:

- `mg1_multilang_graph_v2_1` as the structural base;
- Python `mg2a_operations_v1` and `mg2b_dataflow_v1`;
- non-Python `mg2a_multilang_operations_v2` and `mg2b_multilang_flows_v2`;
- optional Python `mg2c_assessment_v1` records.

The output uses a zero-copy graph design. `graph_nodes.parquet` and `graph_edges.parquet` contain only the integration delta; the complete MG1 node and edge tables remain immutable and are referenced by absolute path, SHA-256, size, and row count in `mg3_multilang_input_contract.json`. Logical graph counts are the checked sum of the referenced base and integration delta.

Python v1 AST IDs differ from MG1 v2.1 IDs. The integration therefore publishes `python_ast_id_mapping.parquet`. A mapping is accepted only when one MG1 v2.1 Python callsite matches the v1 operation's case, relative path, complete line/column span, and immutable evidence reference. Path or line proximity alone is never used. One callsite may correctly map to multiple operations, such as an unresolved-mode `open` call represented as both possible read and possible write.

The authoritative MG3 v2 preparation tables are:

- `unified_operations.parquet`: Python v1 and Shell/JavaScript/TypeScript v2 operations with source origin and mapped structural IDs;
- `unified_flows.parquet`: Python v1 and non-Python v2 flows with separate `flow_analysis_status`;
- `unified_flow_evidence.parquet`: ordered evidence records; Python v1 retains its original ordered evidence references without inventing missing step semantics;
- `unified_policy_annotations.parquet`: only source MG2C records whose operation IDs remain valid;
- `graph_nodes.parquet` and `graph_edges.parquet`: integration delta nodes and edges.

The available Full MG2C artifact was built without a trusted policy. Its Python assessment records remain `UNRESOLVED`/not evaluated, and every operation is counted as policy unavailable. Non-Python operations do not inherit Python-only assessments. Missing policy coverage means unevaluated, never compliant.

The independent validator performs 23 named checks covering schemas, required files, exact source/output hashes, independent source validation, global base/delta ID uniqueness, endpoints, case isolation, AST mapping, flow endpoints, ordered evidence, language partitions, merge reconciliation, source record and status preservation, policy honesty, forbidden labels/predictions, deterministic identity/order, MG3 interface semantics, coverage totals, and stored validation state. Errors include counts and representative samples.

Reproduction:

```powershell
python -m unittest tests.test_graph_mg2_integration_multilang -v

python -m auditor.graph build-mg2-integration-multilang `
  --mg1-multilang-dir results/graph/mg1_multilang_full_v2_1 `
  --mg2a-multilang-dir results/graph/mg2a_multilang_full_v2 `
  --mg2b-multilang-dir results/graph/mg2b_multilang_full_v2 `
  --mg2a-v1-dir results/graph/mg2a_full_v1 `
  --mg2b-v1-dir results/graph/mg2b_full_v1 `
  --mg2c-v1-dir results/graph/mg2c_full_no_policy_v1 `
  --output-dir results/graph/mg2_unified_multilang_full_v2

python -m auditor.graph validate-mg2-integration-multilang `
  --integration-dir results/graph/mg2_unified_multilang_full_v2 `
  --mg1-multilang-dir results/graph/mg1_multilang_full_v2_1 `
  --mg2a-multilang-dir results/graph/mg2a_multilang_full_v2 `
  --mg2b-multilang-dir results/graph/mg2b_multilang_full_v2 `
  --mg2a-v1-dir results/graph/mg2a_full_v1 `
  --mg2b-v1-dir results/graph/mg2b_full_v1 `
  --mg2c-v1-dir results/graph/mg2c_full_no_policy_v1
```

For the deterministic representative checkpoint, add `--representative-trial` and use a new empty output directory. The selector includes Python, Shell, JavaScript, and TypeScript operations plus supported and unresolved flows where present.

MG3 v2 must consume `mg3_multilang_input_interface_v2`, verify all hashes, join operations to MG1 through `ast_entity_id`, join flows through operation IDs, retrieve evidence in `step_index` order, preserve flow and policy statuses as separate dimensions, and treat absent policy rows as unevaluated. It must generate separately versioned `UNREVIEWED` risk candidates without modifying MG2 IDs or interpreting any MG2 field as a human label.

### OBSERVED Full build

The 5,520-case Full build at `results/graph/mg2_unified_multilang_full_v2/` contains 199,641 operations: 13,564 Python v1, 184,532 Shell v2, 1,449 JavaScript v2, and 96 TypeScript v2. It contains 26,478 flows: 110 Python v1, 26,312 Shell v2, 56 JavaScript v2, and zero TypeScript. Merge accounting reports zero exact duplicates, conflicts, rejections, or quarantines.

The non-Python v2 status counts remain exactly 1,297 `STATICALLY_SUPPORTED` and 25,071 `POSSIBLE_BUT_UNRESOLVED`. Adding Python v1 produces unified totals of 1,300 and 25,178 respectively. These are static-analysis evidence states, not confirmed risks. The bundle contains 81,228 ordered evidence records with no orphan or ordering errors in the builder-side independent integration checks.

The zero-copy logical graph contains 2,223,764 nodes and 2,251,112 edges. The materialized integration delta contains 213,205 nodes and 239,683 edges; MG1 contributes the referenced structural base. The available no-policy MG2C source contributes 13,564 Python assessment records, but zero operations were evaluated under a trusted policy, so all 199,641 operations are explicitly policy unavailable.

The Full build took 1,484.778759 seconds on the recorded environment. A concurrent Windows process observation recorded 16,923,582,464 bytes peak working set during legacy recursive upstream validation. Integration-specific base collision and endpoint checks use 65,536-row scans. Independent source revalidation now runs the legacy recursive validator in an isolated child process so its temporary allocations are released before integration checks; reducing the validator's within-process peak remains future engineering work.

The final independent command revalidated the exact source chain and passed all 23 checks with no errors. The persisted `integration_validation.json` records `source_revalidation_performed: true`, the source-specific status distribution, and zero endpoint, evidence, provenance, duplicate, case-isolation, policy-honesty, or forbidden-label errors.
