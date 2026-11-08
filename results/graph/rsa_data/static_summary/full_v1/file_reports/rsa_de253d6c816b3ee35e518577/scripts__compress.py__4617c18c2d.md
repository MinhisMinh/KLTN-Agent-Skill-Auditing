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

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_de253d6c816b3ee35e518577 | scripts/compress.py | python | a5c9958b5b5a7d25ee35ac582ab525a462ce7bb3a6da1cf1af2d2986da92c1e8 | PROCESS_EXEC | 1f63c757b19bbc482fc3fda9faf4220b414336f3674483f3fd7a808207e90036 | fac20610d2f3ae7e81494655daf3bd8fa6a2569837c0330cd122c2f06552d5e2 | subprocess.run | subprocess.run | PYTHON_V1::subprocess.run | RESOLVED | STATICALLY_RESOLVED | NONE | 57 | 58 | 20 | 64 | file-sha256:ac092a0e66b94bc11e3f7c21d47cef2d2b9c5665526454230915ba132a6c03d5:L57-L58 | 3 | 0 | NONE | NO_TARGET_FACT | 0 | 0 | 0 | 0 | 0 | NONE | NONE | PROCESS_EXEC candidate classified from static syntax; execution and runtime payload semantics are not observed. MG1 AST entity 1f63c757b19bbc482fc3fda9faf4220b414336f3674483f3fd7a808207e90036 and callsite fac20610d2f3ae7e81494655daf3bd8fa6a2569837c0330cd122c2f06552d5e2 support the classification; the syntactic symbol is subprocess.run and the resolved API symbol is subprocess.run. Analysis status is STATICALLY_RESOLVED. No target fact is linked to this callsite. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_de253d6c816b3ee35e518577 | scripts/compress.py | python | aa97dde6e062e21f22ab99a0cb046de344a326a91ad4c80ece3762f24c4ae85b | PROCESS_EXEC | 23dd79351dbb8b4d1b65157b6f82f057548a6c9567177ce827cf6f1d2c191c16 | 02b78a136db2847f0feb9196fa36fcb908d92b7090d3266640ef6647fd31b7bf | subprocess.run | subprocess.run | PYTHON_V1::subprocess.run | RESOLVED | STATICALLY_RESOLVED | NONE | 116 | 120 | 17 | 9 | file-sha256:ac092a0e66b94bc11e3f7c21d47cef2d2b9c5665526454230915ba132a6c03d5:L116-L120 | 3 | 0 | NONE | NO_TARGET_FACT | 0 | 0 | 0 | 0 | 0 | NONE | NONE | PROCESS_EXEC candidate classified from static syntax; execution and runtime payload semantics are not observed. MG1 AST entity 23dd79351dbb8b4d1b65157b6f82f057548a6c9567177ce827cf6f1d2c191c16 and callsite 02b78a136db2847f0feb9196fa36fcb908d92b7090d3266640ef6647fd31b7bf support the classification; the syntactic symbol is subprocess.run and the resolved API symbol is subprocess.run. Analysis status is STATICALLY_RESOLVED. No target fact is linked to this callsite. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_de253d6c816b3ee35e518577 | scripts/compress.py | python | dbc6683c14be288833984baed91a7afe722b4dc72707f1d8c731973c1f56e250 | PROCESS_EXEC | 9936dba32bcc1ed994cda8db2a184e407107da7fa681ebe58c9fda262cc7e1cb | 84714ef8e2bcea9c415e328c7c3d34836768208830a7d9f4379410ca6e4f8351 | subprocess.run | subprocess.run | PYTHON_V1::subprocess.run | RESOLVED | STATICALLY_RESOLVED | NONE | 60 | 61 | 20 | 64 | file-sha256:ac092a0e66b94bc11e3f7c21d47cef2d2b9c5665526454230915ba132a6c03d5:L60-L61 | 3 | 0 | NONE | NO_TARGET_FACT | 0 | 0 | 0 | 0 | 0 | NONE | NONE | PROCESS_EXEC candidate classified from static syntax; execution and runtime payload semantics are not observed. MG1 AST entity 9936dba32bcc1ed994cda8db2a184e407107da7fa681ebe58c9fda262cc7e1cb and callsite 84714ef8e2bcea9c415e328c7c3d34836768208830a7d9f4379410ca6e4f8351 support the classification; the syntactic symbol is subprocess.run and the resolved API symbol is subprocess.run. Analysis status is STATICALLY_RESOLVED. No target fact is linked to this callsite. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.