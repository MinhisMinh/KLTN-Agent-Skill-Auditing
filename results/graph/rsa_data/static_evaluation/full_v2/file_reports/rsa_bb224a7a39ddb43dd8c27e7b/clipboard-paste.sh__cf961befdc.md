# File Evidence Report: clipboard-paste.sh

- case_id: `rsa_bb224a7a39ddb43dd8c27e7b`
- relative_path: `clipboard-paste.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 4 operation candidate(s) and 0 flow candidate(s). 2 operation(s) remain unresolved. No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 6 | 4 | 14 | 0 | 2 | 0 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_bb224a7a39ddb43dd8c27e7b | clipboard-paste.sh | shell | 0068a47543fcee724c5ab50d5f1377fb044639bae684868a67fe27b10edfabb1 | FILE_WRITE | 0a54b00ae8f6742b350bc561cbd49ec316206315c27fce8ce55ce879269749f2 | b3828d257f9cf3f0479d3b489db1330aaf5c1d14db81d9fdcb2447b557674687 | UNKNOWN | shell.redirection:unknown | SHELL_FILE_REDIRECTION | SYNTACTIC_LITERAL | APPROXIMATE_CATEGORY | REDIRECTION_DIRECTION_FROM_SYNTAX;TARGET_PATH_NOT_EXPORTED | 4 | 4 | 192 | 196 | file-sha256:000f65d35288ae201d439b701db0275098cd5430322ffa29e52df4198c157779:L4-L4 | 1 | 0 | NONE | NO_TARGET_FACT | 0 | 0 | 0 | 0 | 0 | NONE | REDIRECTION_DIRECTION_FROM_SYNTAX;TARGET_PATH_NOT_EXPORTED | FILE_WRITE candidate classified from a catalogued call, command, or redirection. MG1 AST entity 0a54b00ae8f6742b350bc561cbd49ec316206315c27fce8ce55ce879269749f2 and callsite b3828d257f9cf3f0479d3b489db1330aaf5c1d14db81d9fdcb2447b557674687 support the classification; the syntactic symbol is UNKNOWN and the resolved API symbol is shell.redirection:unknown. Analysis status is APPROXIMATE_CATEGORY. No target fact is linked to this callsite. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_bb224a7a39ddb43dd8c27e7b | clipboard-paste.sh | shell | 191e38cefda14c17be8f0ffa2393d0a44d94f049d4b2d2486fd7541a18f50be7 | PROCESS_EXEC | ee399a84e9ecf8226a2b1579f1c1daf1d6621b7982c95adf55496c6a1d1fb3ad | 63fe283f46f682f017817c3e6e493e0d97f90861a1b509520f6edda7089453ec | pbpaste | shell.command:pbpaste | SHELL_LITERAL_EXTERNAL_COMMAND | SYNTACTIC_LITERAL | POSSIBLE_BUT_UNRESOLVED | EXECUTION_NOT_OBSERVED;SHELL_ALIAS_RESOLUTION_UNSUPPORTED | 2 | 2 | 0 | 7 | file-sha256:000f65d35288ae201d439b701db0275098cd5430322ffa29e52df4198c157779:L2-L2 | 0 | 0 | NONE | NO_TARGET_FACT | 0 | 0 | 0 | 0 | 0 | NONE | EXECUTION_NOT_OBSERVED;SHELL_ALIAS_RESOLUTION_UNSUPPORTED | PROCESS_EXEC candidate classified from static syntax; execution and runtime payload semantics are not observed. MG1 AST entity ee399a84e9ecf8226a2b1579f1c1daf1d6621b7982c95adf55496c6a1d1fb3ad and callsite 63fe283f46f682f017817c3e6e493e0d97f90861a1b509520f6edda7089453ec support the classification; the syntactic symbol is pbpaste and the resolved API symbol is shell.command:pbpaste. Analysis status is POSSIBLE_BUT_UNRESOLVED. No target fact is linked to this callsite. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_bb224a7a39ddb43dd8c27e7b | clipboard-paste.sh | shell | 907d233d558c24141200d7eec1a3f02e7764d0440ffda37686376f36d942f700 | PROCESS_EXEC | b768831b544dceecc432fc5c9f2cc164386a7b16595ad43a7092671f9719a381 | 6170edd87f57e758b0c9d7fb3962569fba062b1bfc8e530ca3cdb56053238b8d | gog | shell.command:gog | SHELL_LITERAL_EXTERNAL_COMMAND | SYNTACTIC_LITERAL | POSSIBLE_BUT_UNRESOLVED | EXECUTION_NOT_OBSERVED;SHELL_ALIAS_RESOLUTION_UNSUPPORTED | 4 | 4 | 1 | 178 | file-sha256:000f65d35288ae201d439b701db0275098cd5430322ffa29e52df4198c157779:L4-L4 | 12 | 1 | FILE_PATH | LITERAL:1 | 0 | 0 | 0 | 0 | 0 | NONE | EXECUTION_NOT_OBSERVED;SHELL_ALIAS_RESOLUTION_UNSUPPORTED | PROCESS_EXEC candidate classified from static syntax; execution and runtime payload semantics are not observed. MG1 AST entity b768831b544dceecc432fc5c9f2cc164386a7b16595ad43a7092671f9719a381 and callsite 6170edd87f57e758b0c9d7fb3962569fba062b1bfc8e530ca3cdb56053238b8d support the classification; the syntactic symbol is gog and the resolved API symbol is shell.command:gog. Analysis status is POSSIBLE_BUT_UNRESOLVED. 1 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_bb224a7a39ddb43dd8c27e7b | clipboard-paste.sh | shell | c5074b609b0c2b5ca495babff5b4730ce5f34f2c43afbe6c382c24dcd5b69165 | FILE_WRITE | 783190bffa65519277a08b6aa0683bea1d18a4345a2727d524c4a45bf757c3c5 | 2ef8467888d2add24777dbee5268b6046da365a7f2e843eb45e68f5a5ebe95fc | UNKNOWN | shell.redirection:> | SHELL_FILE_REDIRECTION | SYNTACTIC_LITERAL | APPROXIMATE_CATEGORY | REDIRECTION_DIRECTION_FROM_SYNTAX;TARGET_PATH_NOT_EXPORTED | 4 | 4 | 180 | 191 | file-sha256:000f65d35288ae201d439b701db0275098cd5430322ffa29e52df4198c157779:L4-L4 | 1 | 1 | FILE_PATH | LITERAL:1 | 0 | 0 | 0 | 0 | 0 | NONE | REDIRECTION_DIRECTION_FROM_SYNTAX;TARGET_PATH_NOT_EXPORTED | FILE_WRITE candidate classified from a catalogued call, command, or redirection. MG1 AST entity 783190bffa65519277a08b6aa0683bea1d18a4345a2727d524c4a45bf757c3c5 and callsite 2ef8467888d2add24777dbee5268b6046da365a7f2e843eb45e68f5a5ebe95fc support the classification; the syntactic symbol is UNKNOWN and the resolved API symbol is shell.redirection:>. Analysis status is APPROXIMATE_CATEGORY. 1 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.