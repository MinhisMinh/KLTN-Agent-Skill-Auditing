# File Evidence Report: clawhub_main.py

- case_id: `rsa_5235e43163cb0da95d1a447e`
- relative_path: `clawhub_main.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 3 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 82 | 46 | 57 | 28 | 24 | 9 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| b405cc44896fb4b62c34d5baf6a5c5d8d174bbacb69b649e36e8dd403ce8f71e | ENV_READ | PYTHON_V1::os.environ.get | STATICALLY_RESOLVED | NONE | 0 |
| c32230366592eda0749183b426b7a70e5b39c400ab15a88319984aff21cee7bb | ENV_READ | PYTHON_V1::os.environ.get | STATICALLY_RESOLVED | NONE | 0 |
| d6ca5235ff86b53013f8d687ade5a9a630167db438bceea03c51af31d3ec31a5 | ENV_READ | PYTHON_V1::os.environ.get | STATICALLY_RESOLVED | NONE | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.