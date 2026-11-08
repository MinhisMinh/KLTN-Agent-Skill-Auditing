# File Evidence Report: tool.py

- case_id: `rsa_cb1aecf34498aee924128649`
- relative_path: `tool.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_NO_FLOW_FOUND`

## Grounded assessment

MG1 status parsed; 2 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 75 | 40 | 66 | 21 | 17 | 5 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_cb1aecf34498aee924128649 | tool.py | python | 9ec5933c9eff1b46c26e7ef80bb67024504024142e121983ee872f5519ce02a9 | FILE_WRITE | 2437da5527d9f9a1413d942b50867d18eb7d01ab0f21c90022784663bf055b94 | 377d3e995b81adb52ea0ca1c4e168ac0db21fef4c4e69d8e0c1969d1edd802e6 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 24 | 24 | 9 | 40 | file-sha256:8b54f02d344d206a23778497c6d60f8d04e59558bf50d48a30ec2dc0173af11c:L24-L24 | 2 | 2 | FILE_PATH | LITERAL:2 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_WRITE candidate classified from a catalogued call, command, or redirection. MG1 AST entity 2437da5527d9f9a1413d942b50867d18eb7d01ab0f21c90022784663bf055b94 and callsite 377d3e995b81adb52ea0ca1c4e168ac0db21fef4c4e69d8e0c1969d1edd802e6 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_cb1aecf34498aee924128649 | tool.py | python | fe85ffd523c810a49e3aa995d09da3341dbf53dfbc67bf943e0dbbb96718a459 | FILE_READ | c7ed528786d6957a77b434366a570065696c54ef2c2beecdd56248a236619f4a | f3cd9add09b339443349ca2c809c5ea64ece13663b6a78d48c36e30ab1008bd5 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 35 | 35 | 9 | 40 | file-sha256:8b54f02d344d206a23778497c6d60f8d04e59558bf50d48a30ec2dc0173af11c:L35-L35 | 2 | 2 | FILE_PATH | LITERAL:2 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_READ candidate classified from a catalogued call, command, or redirection. MG1 AST entity c7ed528786d6957a77b434366a570065696c54ef2c2beecdd56248a236619f4a and callsite f3cd9add09b339443349ca2c809c5ea64ece13663b6a78d48c36e30ab1008bd5 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.