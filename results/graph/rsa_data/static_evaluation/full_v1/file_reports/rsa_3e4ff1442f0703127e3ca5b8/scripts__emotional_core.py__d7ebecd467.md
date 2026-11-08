# File Evidence Report: scripts/emotional_core.py

- case_id: `rsa_3e4ff1442f0703127e3ca5b8`
- relative_path: `scripts/emotional_core.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_NO_FLOW_FOUND`

## Grounded assessment

MG1 status parsed; 9 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 425 | 197 | 192 | 146 | 78 | 8 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 10a1a9011e76b8d5668cde982857110cb998c8b14b18c95dba1d14b22a9c4643 | FILE_WRITE | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |
| 28311c13cb7b9533dbe2f789a4ab727880fb1941bb58312cd237665be64a903f | FILE_READ | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |
| 4a611f92c5c3c18ccae0d494143ad9928f2cce656a36e2f04d814fca40ef73fc | FILE_READ | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |
| 597bc6870d702e312b679f4cebcef5273dc2654f12c7c7eb68705ea7e4171155 | FILE_READ | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |
| 6d8e12eb9b80ac1c1318ec32db9b044b6971092c90aef0dacb9bfb1cdefed06c | FILE_WRITE | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |
| 82d6e845e94cc16b009c3aaa0f5e53701f8b73bca060d81b72037f8b217cf2b5 | FILE_READ | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |
| 96d5840caf47bfdb6aff79c9158f28f060576c283d81562b4590b03dcdcb92ab | ENV_READ | PYTHON_V1::os.environ.get | STATICALLY_RESOLVED | NONE | 0 |
| d0523b442eeed935f0d5830c7fa7a0044369a1d2a86b45125764290d5aebdcb6 | FILE_WRITE | PYTHON_V1::builtins.open | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |
| e8c4caaaecb09ef8e1872357050f53e5787c6f8a2a83bc5fa83e5e230e7f13f3 | ENV_READ | PYTHON_V1::os.environ.get | STATICALLY_RESOLVED | NONE | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.