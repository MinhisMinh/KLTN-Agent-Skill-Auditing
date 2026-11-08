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

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 240a654f4e3a7310d0bc1cf34038bd729779d7dcc99be8f03ed182a5ea179815 | FILE_READ | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |
| 2505831e3ee6efbce850cebef72d1de646cc01005755442126cdda67e00e5a37 | FILE_WRITE | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.