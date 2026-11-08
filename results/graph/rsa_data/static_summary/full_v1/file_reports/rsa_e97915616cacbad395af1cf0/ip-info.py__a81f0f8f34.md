# File Evidence Report: ip-info.py

- case_id: `rsa_e97915616cacbad395af1cf0`
- relative_path: `ip-info.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 3 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 42 | 27 | 26 | 11 | 16 | 5 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_e97915616cacbad395af1cf0 | ip-info.py | python | 26b18b3e5c80a9b652159f445f0fcb9662d96946795f74cc7815eeb2790979a1 | FILE_READ | 54bc17247e3c93d0860649f457e4bd51ffe6c04b5810acb0735f90ba3c0a0ef4 | 30ef4c9cd8c683cb8b1045abbb5aaf67da593cb8c26dc56b56a15dd75c038f6c | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 20 | 20 | 17 | 32 | file-sha256:f2233840363e251a93fc0f9de8ebbfe0c7cb53ce63d95b72f29092d556e3df1b:L20-L20 | 1 | 1 | VARIABLE_REFERENCE | VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_READ candidate classified from a catalogued call, command, or redirection. MG1 AST entity 54bc17247e3c93d0860649f457e4bd51ffe6c04b5810acb0735f90ba3c0a0ef4 and callsite 30ef4c9cd8c683cb8b1045abbb5aaf67da593cb8c26dc56b56a15dd75c038f6c support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 1 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_e97915616cacbad395af1cf0 | ip-info.py | python | 27da8cd9b5e0734ac93f3736d6956d65009fc3dac15a899f307103aa1dde7323 | NETWORK_RECEIVE | 0a4d5594c75ccf9a91ea8f20c1e968b82906453f75fa013ca79e532b56cc99fb | bbc0e367a124308652e42a70c76c0186145c507ecf4a6bfa6659823f4aca0e00 | urllib.request.urlopen | urllib.request.urlopen | PYTHON_V1::urllib.request.urlopen | RESOLVED | APPROXIMATE_CATEGORY | NONE | 7 | 7 | 15 | 75 | file-sha256:f2233840363e251a93fc0f9de8ebbfe0c7cb53ce63d95b72f29092d556e3df1b:L7-L7 | 2 | 3 | FILE_PATH;HOSTNAME;URL | LITERAL:3 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | Network-receive candidate classified from catalogued syntax; transfer success and received content are not observed. MG1 AST entity 0a4d5594c75ccf9a91ea8f20c1e968b82906453f75fa013ca79e532b56cc99fb and callsite bbc0e367a124308652e42a70c76c0186145c507ecf4a6bfa6659823f4aca0e00 support the classification; the syntactic symbol is urllib.request.urlopen and the resolved API symbol is urllib.request.urlopen. Analysis status is APPROXIMATE_CATEGORY. 3 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_e97915616cacbad395af1cf0 | ip-info.py | python | e7c94ff3dfdd527a01544b711c9bd8ae7327dc3ff4f62ace3442e43ea55269d1 | NETWORK_RECEIVE | 19cf0aecc69c5970431424ed08dbf6033cbb7b47df0e927e38e9b009f54c6a7b | 577644cc50c2c2add34c3dc2d6e3ca214dbaaef65606f7e76ec97f2a3102b01b | urllib.request.urlopen | urllib.request.urlopen | PYTHON_V1::urllib.request.urlopen | RESOLVED | APPROXIMATE_CATEGORY | NONE | 26 | 26 | 12 | 51 | file-sha256:f2233840363e251a93fc0f9de8ebbfe0c7cb53ce63d95b72f29092d556e3df1b:L26-L26 | 2 | 2 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:1;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | Network-receive candidate classified from catalogued syntax; transfer success and received content are not observed. MG1 AST entity 19cf0aecc69c5970431424ed08dbf6033cbb7b47df0e927e38e9b009f54c6a7b and callsite 577644cc50c2c2add34c3dc2d6e3ca214dbaaef65606f7e76ec97f2a3102b01b support the classification; the syntactic symbol is urllib.request.urlopen and the resolved API symbol is urllib.request.urlopen. Analysis status is APPROXIMATE_CATEGORY. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.