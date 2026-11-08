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

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_5235e43163cb0da95d1a447e | clawhub_main.py | python | b405cc44896fb4b62c34d5baf6a5c5d8d174bbacb69b649e36e8dd403ce8f71e | ENV_READ | 260ac896de89212c32f007c21780139a1a4b194eab36196e64811195de28092d | 076dffcab41c2129011d1f0f24a86346b270f9eb13e89b9937718ae8a603b3be | os.environ.get | os.environ.get | PYTHON_V1::os.environ.get | RESOLVED | STATICALLY_RESOLVED | NONE | 26 | 26 | 17 | 78 | file-sha256:aba9a5485e4c0c06a8fd7a3dbac3f44998d53819435873be110b16b9ef206561:L26-L26 | 2 | 0 | NONE | NO_TARGET_FACT | 0 | 0 | 0 | 0 | 0 | NONE | NONE | ENV_READ static operation candidate observed. MG1 AST entity 260ac896de89212c32f007c21780139a1a4b194eab36196e64811195de28092d and callsite 076dffcab41c2129011d1f0f24a86346b270f9eb13e89b9937718ae8a603b3be support the classification; the syntactic symbol is os.environ.get and the resolved API symbol is os.environ.get. Analysis status is STATICALLY_RESOLVED. No target fact is linked to this callsite. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_5235e43163cb0da95d1a447e | clawhub_main.py | python | c32230366592eda0749183b426b7a70e5b39c400ab15a88319984aff21cee7bb | ENV_READ | 3b2b42fb24783f833d8c11ad18332e4d0b151b83f8b542652d4b836dc249db21 | 8d9137e8b41a644afb72babb40c1b563f7a43c5b3f0553148af43d67766e424b | os.environ.get | os.environ.get | PYTHON_V1::os.environ.get | RESOLVED | STATICALLY_RESOLVED | NONE | 27 | 27 | 15 | 77 | file-sha256:aba9a5485e4c0c06a8fd7a3dbac3f44998d53819435873be110b16b9ef206561:L27-L27 | 2 | 0 | NONE | NO_TARGET_FACT | 0 | 0 | 0 | 0 | 0 | NONE | NONE | ENV_READ static operation candidate observed. MG1 AST entity 3b2b42fb24783f833d8c11ad18332e4d0b151b83f8b542652d4b836dc249db21 and callsite 8d9137e8b41a644afb72babb40c1b563f7a43c5b3f0553148af43d67766e424b support the classification; the syntactic symbol is os.environ.get and the resolved API symbol is os.environ.get. Analysis status is STATICALLY_RESOLVED. No target fact is linked to this callsite. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_5235e43163cb0da95d1a447e | clawhub_main.py | python | d6ca5235ff86b53013f8d687ade5a9a630167db438bceea03c51af31d3ec31a5 | ENV_READ | 935a704e67cfccb119f6b9e7bdb63b891fd2d28037122053ecc953e2c63a8039 | 6dba10773f076a72df903e7593dc8d9561bc2a063a01bb8d8d667cbe4cd31efa | os.environ.get | os.environ.get | PYTHON_V1::os.environ.get | RESOLVED | STATICALLY_RESOLVED | NONE | 28 | 28 | 17 | 83 | file-sha256:aba9a5485e4c0c06a8fd7a3dbac3f44998d53819435873be110b16b9ef206561:L28-L28 | 2 | 0 | NONE | NO_TARGET_FACT | 0 | 0 | 0 | 0 | 0 | NONE | NONE | ENV_READ static operation candidate observed. MG1 AST entity 935a704e67cfccb119f6b9e7bdb63b891fd2d28037122053ecc953e2c63a8039 and callsite 6dba10773f076a72df903e7593dc8d9561bc2a063a01bb8d8d667cbe4cd31efa support the classification; the syntactic symbol is os.environ.get and the resolved API symbol is os.environ.get. Analysis status is STATICALLY_RESOLVED. No target fact is linked to this callsite. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.