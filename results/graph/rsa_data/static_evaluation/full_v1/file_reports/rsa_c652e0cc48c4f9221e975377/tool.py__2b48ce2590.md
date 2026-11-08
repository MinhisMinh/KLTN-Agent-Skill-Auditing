# File Evidence Report: tool.py

- case_id: `rsa_c652e0cc48c4f9221e975377`
- relative_path: `tool.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 26 | 14 | 16 | 9 | 7 | 6 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| d2c51a86ef60f37835ad7230bebbf7d25953ab80a70acf32b0b9cf2cedda5466 | FILE_READ | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | CONFIG_FILE;FILE_PATH | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.