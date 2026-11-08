# File Evidence Report: run.sh

- case_id: `rsa_43ca2aebe52cb9bf588535f6`
- relative_path: `run.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 11 operation candidate(s) and 2 flow candidate(s). 10 operation(s) remain unresolved. 2 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 20 | 16 | 9 | 2 | 3 | 0 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 01a0870fd4eb7c58438f69bcacb5a85ad6b6a2ec8711e44cefaa0749e9a18260 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 0707e39d0336e7d92a5cbc88cd1144e38ed1b8c045bb9ef1419acda43ef2deaa | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 1be4bf72e9ae3dca2f2b1ffd77dc34a5108bc44baf59f35317de2d96c18930c0 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 3d7cb511047feb82e1cf19c784e47c296f1fe6061529e34e745be2ce5eb72d48 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 50b745d51cacef6f825cb94c10785cc9ee7aa4e77a7ab96a5c3ac13bb70d81c3 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 63202750d4a59e42627497c38b2bfc43eca9960c953820157c361fe3262acfe2 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| 8a729a6b57484039e26e01f75b951e45ca81f586b7929f0fb7209bc53e98103e | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 94f67c27e4338538e300fe3a274f9151f7a8bd26912d0befa5447c4adde18be7 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| bf08e32fd15a5b08f695773247b440022e6219249097b4c26b77616c4db6e48c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| d8b4f2b477affc0bebc47e7e2835571fe6d08437f0a04ea0a63ad42a2578e860 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| f6eae91f9893dcc0bfb2ed0501b64cf114f82d93d33a673188a4cbf097130048 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 42c4ce67ae28823d9b764440d3909601023cec0e2981e376c7d56f85f3a670d8 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 48b1d1007ddeb8e4fea7b54c2182c9871c0890220bf4e25b39a8078845048bdb | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.