# File Evidence Report: simple_run.py

- case_id: `rsa_5235e43163cb0da95d1a447e`
- relative_path: `simple_run.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 1 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 72 | 46 | 40 | 10 | 14 | 5 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_5235e43163cb0da95d1a447e | simple_run.py | python | 2f36e94036a2a2945a89da4d6ec9a39d340f2be59eda3d09a65d41d5876a1d01 | FILE_WRITE | daf87a2e12351719b4d0d3bcd7783f14b8dfca2a316b23d56cf52c945846adf7 | 1f94cae020038112ae3b1e638f9e414d5f4e474091a09f3f46a1cf7f54b9ec12 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 68 | 68 | 13 | 53 | file-sha256:54fa9ad53fd75f6901b11ab3ff2385cd8f6dc811a6635849d4958fc9e794d14b:L68-L68 | 3 | 3 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:2;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_WRITE candidate classified from a catalogued call, command, or redirection. MG1 AST entity daf87a2e12351719b4d0d3bcd7783f14b8dfca2a316b23d56cf52c945846adf7 and callsite 1f94cae020038112ae3b1e638f9e414d5f4e474091a09f3f46a1cf7f54b9ec12 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 3 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.