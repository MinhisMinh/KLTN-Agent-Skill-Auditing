# MG0 Evidence Graph Methodology

**Date:** 2026-10-20  
**Status:** Implemented graph foundation; no risk-edge prediction or GNN training.

## Purpose and boundary

MG0 converts the immutable P1 derived Parquet artifacts into a deterministic heterogeneous evidence graph for each SkillTrustBench case. It reads only `case_features.parquet`, `file_features.parquet`, and `security_features.parquet`. It does not read, import, install, or execute benchmark package contents.

MG0 records containment, finding ownership, and static capability matches. It does not create `CALLS`, `DATA_FLOWS_TO`, `REACHES`, `CONFLICTS_WITH`, or `RISK_EDGE` relationships. Static findings remain indicators and do not prove runtime calls, malicious intent, vulnerabilities, or successful effects.

## Input projection and leakage prevention

The adapter validates the actual P1 schemas, uniqueness, and referential integrity before case limiting. It projects only these columns:

- Cases: `case_id`.
- Files: `case_id`, `relative_path`, `role`, `extension`, `size_bytes`, `decode_status`, and `static_analysis_status`.
- Findings: finding identity, case/file key, line/column span, rule, category, matcher, symbol, metric value, and ruleset version.

Benchmark judgments, risk labels, sources, families, review fields, vulnerability signals, base categories, split assignments, and equivalent provenance metadata are not loaded. `case_id` is retained only for joins and provenance; it is not encoded as a predictor. APICapability nodes are scoped per case so identical symbols in different cases never connect graphs across train, validation, or test partitions.

The P1.5 split manifest is not an MG0 input and no split assignment is exported as a node or edge feature.

## Graph schema

Node IDs and edge IDs are SHA-256 hashes of canonical JSON identities that include `mg0_graph_v1`, the case ID, entity or relation type, and the minimum stable key. Rows use deterministic ordering.

### Nodes

- `Skill`: one per selected `case_id`; contains no benchmark label.
- `File`: one per `(case_id, relative_path)` with whitelisted file metadata.
- `StaticFinding`: one per P1 `finding_id`, retaining evidence locations and `static_indicator` semantics without source snippets.
- `APICapability`: one per `(case_id, category, symbol)` for non-encoding findings. P1 inspection found no non-encoding `(category, symbol)` pair associated with multiple rule IDs; matched rule IDs are still retained as a deterministic list for auditability.

Encoding indicators remain StaticFinding nodes. They do not create APICapability nodes or capability-match edges.

### Edges

- `SKILL_CONTAINS_FILE`: direct P1 case/file join.
- `FILE_HAS_FINDING`: direct `(case_id, relative_path)` join.
- `FINDING_MATCHES_CAPABILITY`: a P1 static indicator matched to a case-scoped capability candidate.

Every edge endpoint must exist and have the same case ID. Cross-case edges are invalid.

## Missingness and coverage

Output attributes distinguish unavailable values from observed values. A file that could only receive encoding scanning is counted as API analysis `not_applicable`; an undecoded file is counted as API analysis `not_available`; unrecognized status values are counted separately. A case with no findings remains a valid graph containing its Skill and File nodes. Absence of a finding is not a `safe` label.

`graph_coverage.csv` contains one row per selected case with node/edge counts and parsing/availability counters. `graph_validation.json` records duplicate IDs, orphan endpoints, cross-case edges, prohibited metadata occurrences, finding-join coverage, and unexpected graph types or provenance levels.

## Reproducibility and outputs

`--limit-cases` selects the lexicographically sorted prefix of case IDs. The builder refuses a non-empty output directory, output under `Project/Dataset`, and output inside the immutable P1 directory. The manifest records input hashes, full input row counts, selected case count, tool and schema versions, environment versions, and `contains_predicted_risk_edges=false`.

Run:

```powershell
python -m auditor.graph build --p1-dir results/eda/skilltrustbench_v1_0_p1_static_v1 --output-dir results/graph/mg0_trial_001 --limit-cases 10
python -m auditor.graph validate --graph-dir results/graph/mg0_trial_001
```

## Limitations and next step

MG0 inherits P1 coverage: Python has AST-derived findings, supported non-Python code uses lexical matching that can include comments or strings, and other decoded files receive encoding checks only. A matched capability is a candidate supported by a static indicator, not a runtime call. MG0 has no data flow, call graph, task-policy comparison, semantic intent, dynamic trace, or risk-edge ground truth.

MG1 is implemented separately in `docs/graph_mg1_methodology.md`, adding versioned Python AST entities and direct structural containment while preserving MG0 IDs. MG2 may add source-to-sink candidates and policy relations only when each edge has traceable evidence. MG3 can define risk-edge candidates without deriving edge labels from case-level maliciousness. GNN work remains outside MG0.
