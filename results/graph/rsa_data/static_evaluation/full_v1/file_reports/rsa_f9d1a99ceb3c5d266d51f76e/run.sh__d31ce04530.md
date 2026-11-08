# File Evidence Report: run.sh

- case_id: `rsa_f9d1a99ceb3c5d266d51f76e`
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
| 19bc11a007d310ac1d9f8911514be1356454dc24f8ae0748953dae42e2270321 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 588c06a03dbb62d65d726def3c5327fc16249ac5e5fb03148f41b8ad73dacb47 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 675ad527f7082411276cf19f7c34c30b17dd0e4c73fa33e2df835bf5e421fcd6 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 6a5f2fac046ac28fd60497b901397fc9c9f3fe52c813683855f7f5bc7d1e9e77 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 71f83d207f31df36e8c50b37669beba9289baef858f80b50a06184c0a2d01583 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 816cd606aeb55f43c2c2ef031c21beacc6aa74a19cb95da71bb3c74de674e760 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 9d3f2025918ca3cfd093674f08cf4ec773d8936954d5f68422371890ff16ec58 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 9d6894f500d17f7937ee40fea1653c7ffd7de45a2442a9d5c000974ccd86553b | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a96906b61fae0b11b0517b563cc67a179d647b3ffac86f0662d0f95665eaf067 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| c0caabb15062b662a041932c8dc73ab3ee98075009e574d148f54790c2107903 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| f5722c8f62f5a6a1c795b07d49749835d9ddcae8e5c6f0e0548b1bb315615c5a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 057210ada7ea9d3d80ec8e5aeb92ba92dab7148ca7c78f510dfa191f0cfeab76 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| ae0f695cfff11b1bc51288204a8dcef96108679a94b599656cedc3d447ac605c | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.