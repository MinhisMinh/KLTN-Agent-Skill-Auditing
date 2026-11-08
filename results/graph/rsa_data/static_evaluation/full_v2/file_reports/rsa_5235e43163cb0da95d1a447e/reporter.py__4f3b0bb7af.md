# File Evidence Report: reporter.py

- case_id: `rsa_5235e43163cb0da95d1a447e`
- relative_path: `reporter.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 147 | 62 | 67 | 54 | 39 | 4 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_5235e43163cb0da95d1a447e | reporter.py | python | e9b9749f1978296924b8f84351b118abb3217d11f97ca3f7f9a9cbc187269eb3 | FILE_WRITE | f26061365840761a138f227427115d62fb6819cf4662d1a4927664e38472b895 | 3dccc0fa39a2d5687eef7dd2a17d9828d3611222d8167c3ed9813ac2b41b29cc | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 23 | 23 | 13 | 50 | file-sha256:afc142e3d3bd5810f4188cb907ff0ac0633ca8250afa4c2b8612fe1ad762f26c:L23-L23 | 3 | 3 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:2;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_WRITE candidate classified from a catalogued call, command, or redirection. MG1 AST entity f26061365840761a138f227427115d62fb6819cf4662d1a4927664e38472b895 and callsite 3dccc0fa39a2d5687eef7dd2a17d9828d3611222d8167c3ed9813ac2b41b29cc support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 3 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.