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

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 26b18b3e5c80a9b652159f445f0fcb9662d96946795f74cc7815eeb2790979a1 | FILE_READ | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | VARIABLE_REFERENCE | 0 |
| 27da8cd9b5e0734ac93f3736d6956d65009fc3dac15a899f307103aa1dde7323 | NETWORK_RECEIVE | PYTHON_V1::urllib.request.urlopen | APPROXIMATE_CATEGORY | FILE_PATH;HOSTNAME;URL | 0 |
| e7c94ff3dfdd527a01544b711c9bd8ae7327dc3ff4f62ace3442e43ea55269d1 | NETWORK_RECEIVE | PYTHON_V1::urllib.request.urlopen | APPROXIMATE_CATEGORY | FILE_PATH;VARIABLE_REFERENCE | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.