# File Evidence Report: analyze.py

- case_id: `rsa_d2437b8b532c761b1f4f285e`
- relative_path: `analyze.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 38 | 13 | 10 | 17 | 2 | 2 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_d2437b8b532c761b1f4f285e | analyze.py | python | 2214c8b69d9a08a7ad51408d70adf19bbb20f5b69098b7618fafa2ef8f2717d9 | FILE_READ | c5fee27a0069091ec30ee607c4e6c7a54abb1bfc92f9a2b5fa2b7c743f08e2a1 | 3a4cf21d916bdee585a03ca929fe1217fef1d8dd5eacb1336e210290ffd2b727 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 25 | 25 | 13 | 28 | file-sha256:dd7bba88497e9a5bf1184c72ef9875e4d3323dfdb1f79f8a1e501330d88d70b9:L25-L25 | 1 | 1 | VARIABLE_REFERENCE | VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_READ candidate classified from a catalogued call, command, or redirection. MG1 AST entity c5fee27a0069091ec30ee607c4e6c7a54abb1bfc92f9a2b5fa2b7c743f08e2a1 and callsite 3a4cf21d916bdee585a03ca929fe1217fef1d8dd5eacb1336e210290ffd2b727 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 1 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.