# File Evidence Report: data_processor.py

- case_id: `rsa_5235e43163cb0da95d1a447e`
- relative_path: `data_processor.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 148 | 55 | 55 | 55 | 29 | 6 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| b018ec1c8508f2593db25e5e04bd7fef87f56b2a45811a91bfa32d7c42897f0c | FILE_READ | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.