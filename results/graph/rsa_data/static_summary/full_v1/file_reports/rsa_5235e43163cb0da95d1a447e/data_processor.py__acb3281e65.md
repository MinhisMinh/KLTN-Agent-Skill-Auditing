# File Evidence Report: data_processor.py

- case_id: `rsa_5235e43163cb0da95d1a447e`
- relative_path: `data_processor.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 148 | 55 | 55 | 55 | 29 | 6 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_5235e43163cb0da95d1a447e | data_processor.py | python | b018ec1c8508f2593db25e5e04bd7fef87f56b2a45811a91bfa32d7c42897f0c | FILE_READ | 5df9936609cac30224a7b0e037cbb6d908cf37640e3880f8bde698ee5b2abbe9 | 37e60c3d28fa9857c2ae62197864f580e8a31b1270ed4ab83472e5ed65ce9a9a | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 18 | 18 | 13 | 34 | file-sha256:ea31055918e329843056dc82d97abe42565e0d21adf336f0a49f44ca05a261ec:L18-L18 | 2 | 2 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:1;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_READ candidate classified from a catalogued call, command, or redirection. MG1 AST entity 5df9936609cac30224a7b0e037cbb6d908cf37640e3880f8bde698ee5b2abbe9 and callsite 37e60c3d28fa9857c2ae62197864f580e8a31b1270ed4ab83472e5ed65ce9a9a support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.