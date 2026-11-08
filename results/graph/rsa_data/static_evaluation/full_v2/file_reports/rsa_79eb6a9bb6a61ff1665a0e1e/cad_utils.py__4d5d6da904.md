# File Evidence Report: cad_utils.py

- case_id: `rsa_79eb6a9bb6a61ff1665a0e1e`
- relative_path: `cad_utils.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 86 | 39 | 36 | 27 | 15 | 4 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_79eb6a9bb6a61ff1665a0e1e | cad_utils.py | python | 3781ebdd2c748fee97852320dc0a471d33dfbf6feab1ef2d2209091b4dbcd52c | FILE_WRITE | 8e912f806024a6eaf086bf40478661e361acea6e524aa2f4a4242da4b45bae28 | 312f0783fddf4bdcad8c02d9d365520f4f72fe1c60a3ee7b04d76f4186fcc10f | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 120 | 120 | 13 | 53 | file-sha256:6546cabd549595be7c1e3b757f4f9ef6ebdd0d110d826e6a80135044d8e75711:L120-L120 | 3 | 3 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:2;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_WRITE candidate classified from a catalogued call, command, or redirection. MG1 AST entity 8e912f806024a6eaf086bf40478661e361acea6e524aa2f4a4242da4b45bae28 and callsite 312f0783fddf4bdcad8c02d9d365520f4f72fe1c60a3ee7b04d76f4186fcc10f support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 3 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.