# File Evidence Report: run.sh

- case_id: `rsa_a81107f9595ee6e53a4f2ff8`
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
| 051c44b1e34f3d14f7b249c6ad06afb73e1f3567d18569dfb207c025d161725a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 482eac183fb9138372b143113af209ddf6ed7b41f1a4e184aefd990cae0f3c8e | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 493d1f25bee38dadb0ec0d11b24f6ad87267a257d2976eebacc671a6028c815e | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 4f44402105be9123c3bc0c0502c8d94cc461671696d5be37536a26882b1d7db5 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 797d5e07a1ef89ded54e5ec06e10bbc8ef311511dc473d11edf11452225c4833 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 92dc39017b33af48143cf7091e219fd43889aba9cb2ae04fb9e8de171c007c0f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a0fe6af5de768f2c3ef9c6a4d58f5c64b046ee7672c3a76cd37ed94403993cc6 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| a54b3a968c00d9c6decb765d72becd1a173bc5cb1d7452ecfaf5457b46793ccd | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| af42141eb04e45bebba1a98d44f1b08784075382514f8eb43188ac1048814dc9 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| ea99f35ceaa0e635d685133e544eb2fb8e497b2aa5acffd9d99aaa0efa2e2528 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| f88bae1aac03f41fcc65b3e458d610f5468703479ccaed0f805f8a95cd8fa0fb | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 8d922c84c1d925c60ff2559bc08a90882b9db2903a06555bc312b81675d91a97 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 9a347315dba4a93a700ae07b68df7bf44bbf9759103dbe6458324f6851f57adb | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.