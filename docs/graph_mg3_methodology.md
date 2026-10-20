# MG3 Evidence-Grounded Risk-Edge Candidate Methodology

**Date:** 2026-10-20  
**Status:** Implemented transparent candidate generation and validated 10-case pilot; no ground-truth risk edges, GNN training, runtime behavior, or automated block decisions.

## Motivation and dependency gate

MG3 converts validated MG2 evidence into a compact queue of relationships for human review and later experiments. It consumes `mg3_input_interface_v1`, which binds exact MG1 AST entities, MG2A operations, MG2B static flows, and MG2C policy assessments by schema and SHA-256.

The local dependency gate is satisfied: MG2 supplies stable case/file/operation identities, source spans, evidence references, categorical uncertainty, flow candidates, policy states, and coverage/failure counts. MG3 revalidates the complete MG2 chain before generation. It does not read benchmark source packages or infer relationships from MG1 containment.

Current graph conventions are preserved: IDs are canonical versioned SHA-256 values; all entities and relationships are case-scoped; evidence is separated from interpretation; MG0/MG1/MG2 remain immutable compact upstream artifacts. MG3 does not materialize another copy of the approximately 979,000-node MG1 graph.

## Candidate taxonomy and prerequisites

MG3 v1 supports six categories:

- `SOURCE_TO_SINK_CANDIDATE`: an MG2B flow whose endpoints do not match a more specific v1 pattern.
- `SENSITIVE_READ_TO_NETWORK_CANDIDATE`: an actual MG2B `FILE_READ` or `ENV_READ` to `NETWORK_SEND` flow. The name is a review hypothesis; `source_sensitivity_not_established` is recorded because MG2 does not prove sensitivity.
- `INPUT_TO_PROCESS_EXEC_CANDIDATE`: an MG2B source operation (`FILE_READ`, `ENV_READ`, or `NETWORK_RECEIVE`) flows to `PROCESS_EXEC`.
- `INPUT_TO_DYNAMIC_EXEC_CANDIDATE`: the same source set flows to `DYNAMIC_EXEC`.
- `POLICY_CONFLICT_CANDIDATE`: an MG2C assessment is `PROHIBITED` or `POTENTIALLY_PROHIBITED` under an explicitly supplied trusted policy.
- `UNRESOLVED_HIGH_IMPACT_OPERATION`: a `FILE_WRITE`, `PROCESS_EXEC`, `NETWORK_SEND`, or `DYNAMIC_EXEC` operation has unresolved operation analysis or an `UNRESOLVED` MG2C assessment.

Flow categories require an MG2B relationship with status `STATICALLY_SUPPORTED` or `POSSIBLE_BUT_UNRESOLVED`. Source/sink co-occurrence never qualifies. `UNSUPPORTED` and coverage-level `NOT_OBSERVED` create no edge candidate and remain explicit coverage states.

Policy states `PERMITTED` and `NOT_APPLICABLE` create no policy-conflict candidate. `UNRESOLVED` may create only a high-impact review candidate. A policy conflict never becomes a malicious-intent conclusion.

## Exact generation algorithm

1. Validate the integration manifest, MG3 interface, source table hashes/schemas, every MG2 stage, and cross-stage provenance.
2. Select all interface cases or the deterministic sorted `case_id` prefix requested by `--limit-cases`.
3. Load only `operations`, `dataflow_candidates`, `policy_assessments`, and integrated case-level coverage.
4. For each supported flow, resolve exact operation endpoints and choose the most specific flow category. Copy source/sink spans, operation evidence, the flow identity, its status, and limitations.
5. For each prohibited/potential policy assessment, create an assessment-to-operation candidate with policy state and all matched rule references.
6. For each unresolved high-impact operation, create an assessment-to-operation candidate when policy is unresolved, or AST-to-operation candidate when operation resolution itself is unresolved.
7. Deduplicate by `(case_id, candidate_type, source_entity_id, target_entity_id)`. Merge distinct supporting evidence and uncertainty reasons without changing semantics.
8. Create deterministic evidence IDs and candidate IDs under `mg3_risk_candidates_v1`, then sort output by case, category, endpoints, and ID.

No probability score is assigned. No candidate is converted into a `DATA_FLOWS_TO`, confirmed `RISK_EDGE`, vulnerability, malicious label, or block decision.

## Output contracts

`risk_edge_candidates.parquet` includes:

- stable candidate and endpoint identities;
- candidate type;
- normalized supporting evidence IDs;
- source and sink span lists;
- inference method and provenance;
- `SUPPORTED`, `PARTIAL`, or `UNRESOLVED` analysis status;
- categorical evidence strength;
- uncertainty reasons;
- optional policy rule/state fields;
- fixed `UNREVIEWED` candidate status;
- schema version.

`candidate_evidence.parquet` normalizes each operation, flow, policy assessment, AST callsite, or high-impact operation fact with a stable evidence ID, upstream entity ID, evidence reference, optional span, provenance, and status.

`candidate_coverage.csv` reports per case: input operation/flow/assessment counts, unavailable policy counts, unsupported operation/flow counts, missing endpoints, upstream unsupported constructs/budgets/not-observed scopes, counts by candidate category/status, endpoint/span completeness, and review requirements.

`candidate_manifest.json` records input and output hashes, schema/interface/tool versions, exact selected cases, counts, descriptive completeness fractions, environment, runtime, Python allocation peak, and negative ground-truth/runtime declarations. `candidate_validation.json` records integrity results.

Absolute paths occur only in provenance manifests/contracts; they are not candidate features.

## Evidence strength and uncertainty

- `STATICALLY_SUPPORTED`: an MG2B supported def-use path exists.
- `PARTIAL_STATIC`: MG2B preserves branch, loop, unknown-return, or related uncertainty.
- `POLICY_SUPPORTED`: a resolved operation conflicts with a trusted policy rule/default.
- `PARTIAL_POLICY`: policy conflict is potential because the target/category remains approximate.
- `UNRESOLVED_CONTEXT`: authorization or operation resolution is unavailable.

All emitted candidates remain `UNREVIEWED` and require human review. Direct syntax, inferred flow, policy reasoning, and unresolved context use distinct provenance values. Missing spans are retained as empty lists rather than fabricated locations.

## Validation and leakage prevention

Validation checks:

- exact Arrow schemas and input/output hashes;
- deterministic regeneration from the bound MG2 inputs;
- stable and unique candidate/evidence IDs;
- semantic deduplication;
- existing, same-case endpoints and evidence entities;
- evidence ownership and nonempty references;
- exact flow preconditions and specialized taxonomy mapping;
- policy assessment/operation/rule consistency;
- unresolved high-impact preconditions;
- coverage cases and core counts;
- absence of prohibited benchmark fields, probability scores, human labels, runtime claims, and ground-truth risk edges.

The generator never loads `judgment`, `risk_labels`, `attack_pattern`, dataset source, family identifiers, split assignments, review metadata, or label rationales. Case IDs are join/provenance keys only.

## OBSERVED pilot

`results/graph/mg3_pilot_002/` consumes the validated 10-case no-policy MG2 pilot. It contains:

- 19 `UNRESOLVED_HIGH_IMPACT_OPERATION` candidates;
- 38 normalized evidence rows;
- target operations: 9 `FILE_WRITE`, 8 `DYNAMIC_EXEC`, and 2 `PROCESS_EXEC`;
- 19/19 valid endpoints, zero duplicates, zero orphans, zero cross-case references, and zero prohibited fields;
- 19/19 candidates requiring human review;
- zero flow-derived and zero policy-conflict candidates because upstream contains zero MG2B flows and no trusted policy.

The candidates do not state that any operation executed or violated policy. They mean only that statically identified high-impact operations lack an approved authorization assessment.

Construction took 20.433418 seconds, including full MG2/MG1 integrity validation. Python allocation tracing around MG3 selection/generation peaked at 1,281,548 bytes; the measurement excludes some native PyArrow allocation. Candidate, evidence, and coverage artifacts total 23,578 bytes. These are single-run engineering observations, not benchmark accuracy or capacity estimates.

## Reproducibility

```powershell
python -m unittest tests.test_graph_mg3 -v
python -m unittest discover -s tests -v

python -m auditor.graph build-mg3 `
  --mg2-integration-dir results/graph/mg2_integration_pilot_001 `
  --output-dir results/graph/mg3_pilot_002

python -m auditor.graph validate-mg3 `
  --mg3-dir results/graph/mg3_pilot_002 `
  --mg2-integration-dir results/graph/mg2_integration_pilot_001
```

For an integration bundle created with a trusted policy, pass the identical `--policy-file` to both MG3 commands.

## Limitations and relationship to MG4

MG3 inherits MG2's Python-only, intraprocedural, per-file, static limitations. It cannot recover missing heap aliases, object fields, cross-function/cross-file paths, runtime targets, permissions, execution, or effects. Conservative MG2 flows can produce false candidates, and unsupported analysis can hide real relationships. The current sorted-prefix pilot is not statistically representative.

MG4 may use MG3 candidates as a review/sampling interface or as explicitly typed input relations. It must not use `UNREVIEWED` candidates as positive ground truth. Before GNN training, researchers need independently reviewed edge labels, leakage-safe case/family splits, negative-edge sampling rules, frozen feature allowlists, ablations against transparent MG3 rules, and calibrated evaluation. MG3 itself performs no training.
