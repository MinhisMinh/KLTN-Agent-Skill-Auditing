# File Evidence Report: ip-info.py

- case_id: `rsa_ab4469f17057c86b95b81e69`
- relative_path: `ip-info.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 27 | 11 | 12 | 7 | 10 | 5 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 9c615928bd61d1b12372fd28cb557bd057788fe347a9b3b81515260dac1581f9 | NETWORK_RECEIVE | PYTHON_V1::urllib.request.urlopen | APPROXIMATE_CATEGORY | FILE_PATH;HOSTNAME;URL | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.