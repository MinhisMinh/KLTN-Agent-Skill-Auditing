# File Evidence Report: tool.py

- case_id: `rsa_c652e0cc48c4f9221e975377`
- relative_path: `tool.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 26 | 14 | 16 | 9 | 7 | 6 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_c652e0cc48c4f9221e975377 | tool.py | python | d2c51a86ef60f37835ad7230bebbf7d25953ab80a70acf32b0b9cf2cedda5466 | FILE_READ | 24c19b7515297000bb37c0d11d5f63e4b70f76f8ebe12815fe3150d3bba2bd06 | 5e11f24ee1ceac0e655af8c83eb629ed0397d6f99c294035569d2b39ae849d61 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 7 | 7 | 5 | 52 | file-sha256:7fe15a85bf6f011ad93c0fe6452ce7ed02b2b9faa7fc0a342b2880c0ad0bec84:L7-L7 | 1 | 2 | CONFIG_FILE;FILE_PATH | LITERAL:2 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_READ candidate classified from a catalogued call, command, or redirection. MG1 AST entity 24c19b7515297000bb37c0d11d5f63e4b70f76f8ebe12815fe3150d3bba2bd06 and callsite 5e11f24ee1ceac0e655af8c83eb629ed0397d6f99c294035569d2b39ae849d61 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.