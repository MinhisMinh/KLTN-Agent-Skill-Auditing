# File Evidence Report: batch_export.py

- case_id: `rsa_79eb6a9bb6a61ff1665a0e1e`
- relative_path: `batch_export.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_NO_FLOW_FOUND`

## Grounded assessment

MG1 status parsed; 2 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 147 | 72 | 94 | 56 | 56 | 9 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 8fbda99432233e3447d70ddd867ba99da4910b034098bea5eeee8f51bd497c7b | FILE_READ | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |
| aacce9352960fea8c49194ea41f97127ee9685f3380b4d7052c42ebe2e58f0a5 | FILE_WRITE | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.