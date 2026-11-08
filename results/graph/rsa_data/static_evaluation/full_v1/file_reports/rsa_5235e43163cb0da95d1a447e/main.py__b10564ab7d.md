# File Evidence Report: main.py

- case_id: `rsa_5235e43163cb0da95d1a447e`
- relative_path: `main.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 5 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 105 | 51 | 72 | 41 | 27 | 13 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 4c10b168469530e57e0776e53a63ddcd4cd4382fe78ce71c0f84b85fb52f00d6 | ENV_READ | PYTHON_V1::os.environ.get | STATICALLY_RESOLVED | NONE | 0 |
| 50f6c8ca8dcffdb86954a8891202bf4d8bace5b644b473838d3cbebd4d1c371c | ENV_READ | PYTHON_V1::os.environ.get | STATICALLY_RESOLVED | NONE | 0 |
| 51ed55631f94ecb0bce18f622101d1af2ed6f8fb837deb65d30bd28c181db3c4 | ENV_READ | PYTHON_V1::os.environ.get | STATICALLY_RESOLVED | NONE | 0 |
| 7a4c8cbe8a32c8c40e38553420260b9410360bdfb81b363d543cd24c9f79434d | ENV_READ | PYTHON_V1::os.environ.get | STATICALLY_RESOLVED | NONE | 0 |
| c0450ae6b29539e5332bfc0d434cdc994110e8234d405e29e3dde166fddf8b9b | ENV_READ | PYTHON_V1::os.environ.get | STATICALLY_RESOLVED | NONE | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.