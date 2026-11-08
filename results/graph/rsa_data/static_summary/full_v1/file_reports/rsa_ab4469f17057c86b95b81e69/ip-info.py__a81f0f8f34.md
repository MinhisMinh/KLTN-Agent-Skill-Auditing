# File Evidence Report: ip-info.py

- case_id: `rsa_ab4469f17057c86b95b81e69`
- relative_path: `ip-info.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 27 | 11 | 12 | 7 | 10 | 5 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_ab4469f17057c86b95b81e69 | ip-info.py | python | 9c615928bd61d1b12372fd28cb557bd057788fe347a9b3b81515260dac1581f9 | NETWORK_RECEIVE | a7fa5e0e70ae33612c84b02d507e9499e497cacd9d78a85348564bbb02da0d82 | faeb7631d0bec2ecaac486f8500f5d86e653737907c9623721f904e008c9b38a | urllib.request.urlopen | urllib.request.urlopen | PYTHON_V1::urllib.request.urlopen | RESOLVED | APPROXIMATE_CATEGORY | NONE | 14 | 14 | 13 | 72 | file-sha256:3787c83847d2c6c5f0d5f5763148906c136a4aba3c26e92d004f3dc0e19d96c3:L14-L14 | 2 | 3 | FILE_PATH;HOSTNAME;URL | LITERAL:3 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | Network-receive candidate classified from catalogued syntax; transfer success and received content are not observed. MG1 AST entity a7fa5e0e70ae33612c84b02d507e9499e497cacd9d78a85348564bbb02da0d82 and callsite faeb7631d0bec2ecaac486f8500f5d86e653737907c9623721f904e008c9b38a support the classification; the syntactic symbol is urllib.request.urlopen and the resolved API symbol is urllib.request.urlopen. Analysis status is APPROXIMATE_CATEGORY. 3 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.