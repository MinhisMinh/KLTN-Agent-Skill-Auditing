# File Evidence Report: ip-info.sh

- case_id: `rsa_4fe580d8d91258c7c45c60e3`
- relative_path: `ip-info.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 8 operation candidate(s) and 6 flow candidate(s). 5 operation(s) remain unresolved. 6 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 11 | 8 | 10 | 0 | 4 | 1 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 3315d6ff6f7ede9ee5ec362c4fbd6c401de1676f227c7014809940d66dc02762 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 2 |
| 60bed544841a9d02a245bd52e7043eaf03229dfccc349dcc09ee3aa0a68c29f6 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 1 |
| 645cf5977473140c065dcb52a2bb654686d82e2c8a227783414bf95c0dd6560b | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 2 |
| 6486ef021fad3b177fbc34a327ca64a9ba905adf630aee1fe4f01f73925aa714 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 3 |
| 7ca3123770df34ca67858753026c048f855794376985058abe6886b73a12e148 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 1 |
| 858300480db0c41558157687cd2f905a5757886db294707d0eaa715903ca1011 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a209f4dff9014e4f433656ec6171c9311849194490017ac7a24837ea8a79b4af | NETWORK_RECEIVE | SHELL_CURL_DEFAULT_RECEIVE | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| ec92f13973426c7fb777b5d27f422314f235cae1e3651b0838130e3753ccde27 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 3 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 3f3a9d02d9bb9c241e13891e2347d5a3188cb3850472fe06b74f8c0192ea9a9d | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved"] |
| 49af8d808468423774bfb94e81b76e9b2cf78b3d268ff703ee617d443ac70a10 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved"] |
| 571b0583814edde49ba65633dd648e51c7aab040a533c5ca176754c253218ebe | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved"] |
| 6ac950e7a9a4d0bdcc03b4fdcf1f9985f835b6b2b5454e1314f192d96cce95d8 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved"] |
| 7e646c3ad293dc6df6c7ae0d7bc8086b1dda4ddc35bec38e9151913f64e0bb9e | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved"] |
| bb3ca87402d00a3ed24d3ff8b8f9c95f2ce58492a0053b3fa796e1433e25ca1c | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.