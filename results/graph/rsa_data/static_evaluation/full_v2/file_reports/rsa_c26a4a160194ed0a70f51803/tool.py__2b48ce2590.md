# File Evidence Report: tool.py

- case_id: `rsa_c26a4a160194ed0a70f51803`
- relative_path: `tool.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_NO_FLOW_FOUND`

## Grounded assessment

MG1 status parsed; 3 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 129 | 61 | 72 | 41 | 31 | 7 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_c26a4a160194ed0a70f51803 | tool.py | python | 03514eb1f4ae719e0d49eda8172d981a2b57247c75e815b2c65a67d7f4080e62 | FILE_WRITE | d7d7ab5bc29152af484ebbf80ef30dc34210a5d19ab2a60416f8f38a2b16f75d | 3e7761f5decfa1e8214e86ee780eecaea49c1e8657cc0a7d38c0fa7fdd75d393 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 36 | 36 | 13 | 39 | file-sha256:20708c9da8d0e6c594174cbaa170b506bc57f63a6c64453ab91a5b895260544b:L36-L36 | 2 | 2 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:1;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_WRITE candidate classified from a catalogued call, command, or redirection. MG1 AST entity d7d7ab5bc29152af484ebbf80ef30dc34210a5d19ab2a60416f8f38a2b16f75d and callsite 3e7761f5decfa1e8214e86ee780eecaea49c1e8657cc0a7d38c0fa7fdd75d393 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_c26a4a160194ed0a70f51803 | tool.py | python | 99f560017e345e9d3fc751018d1480f343765ba35c76b78ae0b5ec17542c7302 | FILE_WRITE | c49dc1419e4e4c2015d77dfa4686379b142b35f37b350b06484a2180d812404e | 07735f038849fd8d208e661685bbe41aece218f94692c298d7fb596dd31ae5d5 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 103 | 103 | 13 | 43 | file-sha256:20708c9da8d0e6c594174cbaa170b506bc57f63a6c64453ab91a5b895260544b:L103-L103 | 2 | 2 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:1;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_WRITE candidate classified from a catalogued call, command, or redirection. MG1 AST entity c49dc1419e4e4c2015d77dfa4686379b142b35f37b350b06484a2180d812404e and callsite 07735f038849fd8d208e661685bbe41aece218f94692c298d7fb596dd31ae5d5 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_c26a4a160194ed0a70f51803 | tool.py | python | 9be4c78809450d4540bebe279754da0056e51e6a8b731cdb1e617ec7ef10a856 | FILE_READ | 4dcdf38ea0751afaaa2700e98cfb477b4af452f05645a76cbeaae3d66be319ed | 7f384c76a0d64748b54228094ac6e7d9376e622a9134909d6af0ff3c506cab1f | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 48 | 48 | 13 | 39 | file-sha256:20708c9da8d0e6c594174cbaa170b506bc57f63a6c64453ab91a5b895260544b:L48-L48 | 2 | 2 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:1;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_READ candidate classified from a catalogued call, command, or redirection. MG1 AST entity 4dcdf38ea0751afaaa2700e98cfb477b4af452f05645a76cbeaae3d66be319ed and callsite 7f384c76a0d64748b54228094ac6e7d9376e622a9134909d6af0ff3c506cab1f support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.