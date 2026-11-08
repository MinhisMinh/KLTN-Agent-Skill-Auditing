# File Evidence Report: scripts/analyzer_generic.py

- case_id: `rsa_2d1974105eb69d1b2ebf022c`
- relative_path: `scripts/analyzer_generic.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 297 | 170 | 192 | 66 | 26 | 10 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_2d1974105eb69d1b2ebf022c | scripts/analyzer_generic.py | python | b2e2a81e470e0971b1cefd85d8821373571c79926519dcf6f6e7b0087832d814 | FILE_READ | 48e5f65d0801f1f044816b3f75f0bd8991a840dcb537ea4449b71b33d0bb3c64 | fb5254ec024163128039019c7565191169f4ac5a0f0d2ab706e17d15f7d3a0a2 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 44 | 44 | 13 | 53 | file-sha256:c6b1ee67f953955c538502c5e9fc63b40282568c3d40d5064c74b6957faea6a5:L44-L44 | 3 | 3 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:2;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_READ candidate classified from a catalogued call, command, or redirection. MG1 AST entity 48e5f65d0801f1f044816b3f75f0bd8991a840dcb537ea4449b71b33d0bb3c64 and callsite fb5254ec024163128039019c7565191169f4ac5a0f0d2ab706e17d15f7d3a0a2 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 3 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.