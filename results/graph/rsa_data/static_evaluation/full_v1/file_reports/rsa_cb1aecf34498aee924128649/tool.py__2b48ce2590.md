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

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 9ec5933c9eff1b46c26e7ef80bb67024504024142e121983ee872f5519ce02a9 | FILE_WRITE | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH | 0 |
| fe85ffd523c810a49e3aa995d09da3341dbf53dfbc67bf943e0dbbb96718a459 | FILE_READ | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.