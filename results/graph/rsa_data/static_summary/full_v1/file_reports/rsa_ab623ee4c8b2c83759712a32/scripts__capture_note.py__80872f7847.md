# File Evidence Report: scripts/capture_note.py

- case_id: `rsa_ab623ee4c8b2c83759712a32`
- relative_path: `scripts/capture_note.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_NO_FLOW_FOUND`

## Grounded assessment

MG1 status parsed; 2 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 57 | 32 | 35 | 14 | 18 | 6 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_ab623ee4c8b2c83759712a32 | scripts/capture_note.py | python | 240a654f4e3a7310d0bc1cf34038bd729779d7dcc99be8f03ed182a5ea179815 | FILE_READ | 30a73d9716a862b2e1bc939eb5ed345491ede6f136196cc9a3059e74bdbdf91b | 87a0fcbd71f15c45d1a3510b9ea632e8f73382d37bf44a9042476624ad767989 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 17 | 17 | 13 | 34 | file-sha256:7b0cfcef7e9c9c84dfbe429f42a6caea60974fbe349a77a4a286ce0f314bd2fc:L17-L17 | 2 | 2 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:1;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_READ candidate classified from a catalogued call, command, or redirection. MG1 AST entity 30a73d9716a862b2e1bc939eb5ed345491ede6f136196cc9a3059e74bdbdf91b and callsite 87a0fcbd71f15c45d1a3510b9ea632e8f73382d37bf44a9042476624ad767989 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_ab623ee4c8b2c83759712a32 | scripts/capture_note.py | python | 2505831e3ee6efbce850cebef72d1de646cc01005755442126cdda67e00e5a37 | FILE_WRITE | a8d6cd1798fe49adc870be74d5e23a5a95097021b163c52d21a49716ae2d5dcb | a841b6efd016ea79a7a39f21a2924ef55da882b68fd0f18004abc28acfa020e5 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 23 | 23 | 9 | 30 | file-sha256:7b0cfcef7e9c9c84dfbe429f42a6caea60974fbe349a77a4a286ce0f314bd2fc:L23-L23 | 2 | 2 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:1;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_WRITE candidate classified from a catalogued call, command, or redirection. MG1 AST entity a8d6cd1798fe49adc870be74d5e23a5a95097021b163c52d21a49716ae2d5dcb and callsite a841b6efd016ea79a7a39f21a2924ef55da882b68fd0f18004abc28acfa020e5 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.