# Comprehensive RSA Static Evidence Evaluation — MG1 + MG2A + MG2B

## 1. Scope, dataset and provenance

100-skill RSA inventory hash: `c0b9ce8e58e08a6eb97fbb0c85bf28bdd8184c0f4bcddd33e666ed3da40382b2`. All three input stages independently validate. No RSA code was executed.

## 2. MG1 structural statistics

8,893 AST entities, 3,286 callsites, 3,530 arguments, 2,857 bindings, 1,099 targets and 253 references.

## 3. MG2A operation statistics

| operation_type | total_candidates | unique_file_count | unique_skill_count | unresolved_percentage | operations_not_in_emitted_flow |
|---|---|---|---|---|---|
| ENV_READ | 639 | 52 | 43 | 98.435055 | 470 |
| FILE_READ | 48 | 43 | 43 | 0.0 | 31 |
| FILE_WRITE | 164 | 63 | 53 | 0.0 | 51 |
| PROCESS_EXEC | 234 | 54 | 46 | 97.008547 | 101 |
| NETWORK_SEND | 38 | 23 | 23 | 100.0 | 0 |
| NETWORK_RECEIVE | 50 | 28 | 28 | 76.0 | 4 |
| DYNAMIC_EXEC | 112 | 41 | 33 | 100.0 | 112 |

## 4. MG2B flow statistics

| source_sink_pair | flow_count | statically_supported_count | unresolved_count | file_count | skill_count |
|---|---|---|---|---|---|
| ENV_READ->FILE_WRITE | 34 | 0 | 34 | 19 | 19 |
| ENV_READ->NETWORK_SEND | 81 | 0 | 81 | 21 | 21 |
| ENV_READ->PROCESS_EXEC | 135 | 0 | 135 | 41 | 33 |
| FILE_READ->FILE_WRITE | 16 | 15 | 1 | 16 | 16 |
| FILE_READ->NETWORK_SEND | 1 | 0 | 1 | 1 | 1 |
| NETWORK_RECEIVE->DYNAMIC_EXEC | 0 | 0 | 0 | 0 | 0 |
| NETWORK_RECEIVE->FILE_WRITE | 75 | 7 | 68 | 25 | 25 |
| NETWORK_RECEIVE->NETWORK_SEND | 1 | 0 | 1 | 1 | 1 |
| NETWORK_RECEIVE->PROCESS_EXEC | 0 | 0 | 0 | 0 | 0 |

## 5. Per-language coverage

| language_id | file_count | parsed_file_count | parse_error_file_count | ast_entity_count | operation_count | flow_count |
|---|---|---|---|---|---|---|
| UNSUPPORTED | 279 | 0 | 0 | 0 | 0 | 0 |
| javascript | 1 | 1 | 0 | 285 | 8 | 1 |
| json | 10 | 10 | 0 | 3148 | 0 | 0 |
| python | 29 | 29 | 0 | 3288 | 45 | 0 |
| shell | 54 | 52 | 2 | 2054 | 1232 | 342 |
| yaml | 2 | 2 | 0 | 118 | 0 | 0 |

## 6. Per-file analysis

All 375 files appear exactly once in `files_all.csv`; detailed deterministic reports are under `file_reports/`.

## 7. Per-skill/case analysis

All 100 skills appear exactly once in `skills_all.csv` and have reports under `case_reports/`.

## 8. Per-action analysis

All 1285 MG2A operation IDs appear once in `actions_all.csv`; raw values and payloads are not exported.

## 9. Source→sink evidence analysis

All 343 MG2B flows appear once in `flows_all.csv`; endpoint FK and same-file/case constraints validate.

## 10. Uncertainty and unresolved cases

Unresolved operations: 1,044; unresolved flows: 321. Shell variable expansions remain unresolved origins.

## 11. Benign/malicious descriptive EDA

Labels are used only in `label_descriptive_eda.csv`. Differences may reflect file/language/template composition and are not detection accuracy.

## 12. Error and quality analysis

See `error_analysis.md`, `quality_coverage_summary.csv`, and the deterministic unlabelled review/annotation tables.

## 13. Eight-category taxonomy readiness

The readiness matrix records evidence and gaps as hypotheses only. Semantic context is required for all categories; runtime verification is required for behavior confirmation.

## 14. Threats to validity

Small balanced corpus, source/template shortcuts, parser coverage gaps, broad unresolved Shell syntax, incomplete target sensitivity, and intraprocedural same-file flow scope limit interpretation and generalization.

## 15. Recommendations for the next development stage

Prioritize MG2A Shell origin/command resolution, target/destination context, independently reviewed action/flow samples, and MG2B alias/interprocedural coverage. Only then perform taxonomy mapping and Semantic comparison; Sandbox remains future explicitly authorized work.
