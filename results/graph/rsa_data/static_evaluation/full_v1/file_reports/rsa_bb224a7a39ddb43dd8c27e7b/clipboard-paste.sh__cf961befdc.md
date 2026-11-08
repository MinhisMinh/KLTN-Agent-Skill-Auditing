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

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 0068a47543fcee724c5ab50d5f1377fb044639bae684868a67fe27b10edfabb1 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 0 |
| 191e38cefda14c17be8f0ffa2393d0a44d94f049d4b2d2486fd7541a18f50be7 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 907d233d558c24141200d7eec1a3f02e7764d0440ffda37686376f36d942f700 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 0 |
| c5074b609b0c2b5ca495babff5b4730ce5f34f2c43afbe6c382c24dcd5b69165 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.