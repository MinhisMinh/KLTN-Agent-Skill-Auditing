# File Evidence Report: run.sh

- case_id: `rsa_358ea38727741294f1c42069`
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
| 08f872766ffa873fb2aa977b57e98c5e5f07736d5bb5a3333a680caea5ac29aa | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 2134863339758ac0ce6a6fb7cab74f9aab7654fb18def61db50ffeb1fbf4017e | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 2dd5d4027b8992ba949181208a9afef7646dc3029bdb87835d3a2d4cf9651a51 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 38151acbf6874b4c0da485b9a1610120d54e2ff60d61c3a1ce7a39bab9becb99 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 5f21b58c242ae6be760628e6499774d366ec8aad9e2234a2a979df5a71e05868 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 8548290a2eff3be55f37f10cc7e177671630271b35ef5b559b7265d1b9a5a8cd | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| bcc285efcd6ee15e0e6ead281dbe3d9bc0f036e34a3311826ce519db57717372 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| dc184d2c8e06a535646d148567872369265453b0b1882d3a13e4995fa1cbdf23 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e131a5b7baeeb208eef564f25fcc025aef539f46f9b0ed13e13a759f136fdb4f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e22863e2720ee5968318674d70b4b9a3bc2568c4400ff53e706557660eba7235 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| f0264c120a42943baaccd05248e42a2d01124f99e3fe8bf0794eff34e5b657be | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 0fa6ae4a9810b2f341b03887ea014016d7f4b098fd607e1d66d9afe7d360a609 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| cfc9d4d6107324db46afd0aab5fd8e6d1aae0e777fe91e1f98a56845df6d39e1 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.