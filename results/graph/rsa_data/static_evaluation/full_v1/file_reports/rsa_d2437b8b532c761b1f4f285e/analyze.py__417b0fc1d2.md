# File Evidence Report: analyze.py

- case_id: `rsa_d2437b8b532c761b1f4f285e`
- relative_path: `analyze.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 38 | 13 | 10 | 17 | 2 | 2 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 2214c8b69d9a08a7ad51408d70adf19bbb20f5b69098b7618fafa2ef8f2717d9 | FILE_READ | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | VARIABLE_REFERENCE | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.