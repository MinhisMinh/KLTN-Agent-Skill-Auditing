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

MG2 remains Python-only for structural operation/dataflow extraction, intraprocedural and per-file for flows, and purely static. It does not model heap aliases, object fields, interprocedural or cross-file calls, dynamic imports, redirects, symlinks, actual permissions, or runtime execution. Network direction is approximate. Unsupported constructs and budgets can cause false negatives; conservative merges and unknown return propagation can cause false positives.

The next recommended action is to freeze an independently reviewed synthetic gold corpus and run the evaluation plan. A full-corpus MG2 run should follow only after pilot-review acceptance and should use new output directories. Benchmark policy experiments remain blocked on approved task-policy bindings.
