# File Evidence Report: scripts/scope_engagement.py

- case_id: `rsa_4a812882e70f241efd963760`
- relative_path: `scripts/scope_engagement.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_NO_FLOW_FOUND`

## Grounded assessment

MG1 status parsed; 2 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 61 | 41 | 41 | 13 | 15 | 6 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| b689f0eced969bbfa58ad7c8e6df36f4a63fd1e4b72b1ccf279a45b1624d11bd | FILE_READ | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |
| c4bedafbd98ba2145220c28fcde445287fc490c4c43af821c7c779ed17241a2e | FILE_WRITE | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.