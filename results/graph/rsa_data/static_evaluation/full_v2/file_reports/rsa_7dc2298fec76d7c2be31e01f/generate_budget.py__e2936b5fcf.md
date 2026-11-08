# File Evidence Report: generate_budget.py

- case_id: `rsa_7dc2298fec76d7c2be31e01f`
- relative_path: `generate_budget.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 239 | 120 | 199 | 67 | 58 | 5 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_7dc2298fec76d7c2be31e01f | generate_budget.py | python | be75487adbb2ebb2f2a63f7deb2dd598f0a3bd87a6f86f3f5290c3677527052a | FILE_READ | 31f38f891f5a243fac60b2cec2af34cbb8db29246d702447ec653f4443acc44b | b9b9fa8460b37428572e346467619189a1ac374281cf94997df1d803a0a3e546 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 60 | 60 | 9 | 53 | file-sha256:33ce81723299e49599f893064defb0a8d9cc99ba46cb87c0d76b486999767e3f:L60-L60 | 3 | 3 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:2;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_READ candidate classified from a catalogued call, command, or redirection. MG1 AST entity 31f38f891f5a243fac60b2cec2af34cbb8db29246d702447ec653f4443acc44b and callsite b9b9fa8460b37428572e346467619189a1ac374281cf94997df1d803a0a3e546 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 3 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.