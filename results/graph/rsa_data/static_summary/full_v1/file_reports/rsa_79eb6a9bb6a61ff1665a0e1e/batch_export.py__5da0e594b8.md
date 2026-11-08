# File Evidence Report: batch_export.py

- case_id: `rsa_79eb6a9bb6a61ff1665a0e1e`
- relative_path: `batch_export.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_NO_FLOW_FOUND`

## Grounded assessment

MG1 status parsed; 2 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 147 | 72 | 94 | 56 | 56 | 9 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_79eb6a9bb6a61ff1665a0e1e | batch_export.py | python | 8fbda99432233e3447d70ddd867ba99da4910b034098bea5eeee8f51bd497c7b | FILE_READ | 185bcc6ed3d74e96cb1f29174b5832ce64f0a3781effd49819fd33ba8bc93117 | 03977291aba4b72fdd6b7eef320b21b95014b58765eee2519fa3b8ff7edfdc19 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 71 | 71 | 33 | 54 | file-sha256:6702d6731246e715575ed6e09f79a4c06c569d7329c08a910bedc3976d128938:L71-L71 | 2 | 2 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:1;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_READ candidate classified from a catalogued call, command, or redirection. MG1 AST entity 185bcc6ed3d74e96cb1f29174b5832ce64f0a3781effd49819fd33ba8bc93117 and callsite 03977291aba4b72fdd6b7eef320b21b95014b58765eee2519fa3b8ff7edfdc19 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_79eb6a9bb6a61ff1665a0e1e | batch_export.py | python | aacce9352960fea8c49194ea41f97127ee9685f3380b4d7052c42ebe2e58f0a5 | FILE_WRITE | 1d1cd546529cb80991cdd939aaf86d4979114de0edab9767e3279bf0ffc13ed6 | ba5d4c6cc0f32372f31b6b8ae8bcbb8158952937a2d3377b65b8c52c4db0598c | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 78 | 78 | 13 | 35 | file-sha256:6702d6731246e715575ed6e09f79a4c06c569d7329c08a910bedc3976d128938:L78-L78 | 2 | 2 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:1;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_WRITE candidate classified from a catalogued call, command, or redirection. MG1 AST entity 1d1cd546529cb80991cdd939aaf86d4979114de0edab9767e3279bf0ffc13ed6 and callsite ba5d4c6cc0f32372f31b6b8ae8bcbb8158952937a2d3377b65b8c52c4db0598c support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.