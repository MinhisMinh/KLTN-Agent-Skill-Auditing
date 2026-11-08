# File Evidence Report: scripts/compress.py

- case_id: `rsa_de253d6c816b3ee35e518577`
- relative_path: `scripts/compress.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 3 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 179 | 100 | 117 | 40 | 63 | 6 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| a5c9958b5b5a7d25ee35ac582ab525a462ce7bb3a6da1cf1af2d2986da92c1e8 | PROCESS_EXEC | PYTHON_V1::subprocess.run | STATICALLY_RESOLVED | NONE | 0 |
| aa97dde6e062e21f22ab99a0cb046de344a326a91ad4c80ece3762f24c4ae85b | PROCESS_EXEC | PYTHON_V1::subprocess.run | STATICALLY_RESOLVED | NONE | 0 |
| dbc6683c14be288833984baed91a7afe722b4dc72707f1d8c731973c1f56e250 | PROCESS_EXEC | PYTHON_V1::subprocess.run | STATICALLY_RESOLVED | NONE | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.