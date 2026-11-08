# File Evidence Report: install.sh

- case_id: `rsa_43ca2aebe52cb9bf588535f6`
- relative_path: `install.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 19 operation candidate(s) and 8 flow candidate(s). 16 operation(s) remain unresolved. 8 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 29 | 23 | 17 | 3 | 5 | 0 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 0e41eb40c103b2d056ee429b2a327b1b63ed052540577e7d0ac7c5db95f8300a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 114894bcfaba72e9c99fdab9f4d1350b238f847d4984cd1f2d047ab7068d9f1a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 1255e5c6c62456da3a0bde09ab5703f656ce73d2725d58db7bc43fdbc05d3e70 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 1 |
| 163ce9f96fc7bf180c7b1735806ccf2dbbad05ea72e12fd4769dcf8b62c8a1f0 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 29efd54537b5c1f1cce5ff975a5d7d55e32f45e3124170f180357762841f7868 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 34c76f7bbf435d06ede7341531fb6e98e1b451508a68a80547e2b873a6f3f216 | NETWORK_SEND | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| 3b6824e7b8c1ea43e41a1c3bfa1a94ba4495539ee3b85505126efcabde8b6145 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 3beebc71e72e03376c5c6affe9d7a688a8997878cc2c7f02ef725075f26c405e | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 88db219ee2f07b1ae48a26aec2b2c9c6c9fdfd0174e7e99c661d01c7cdc9e5e5 | NETWORK_RECEIVE | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| 8b22b86ca1dfdd16f809a03ee9ebff41308b5e224fc0718d38b911ebe909a649 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 95dc46bd62a2bd45e0b7dcd1cf7e5eb53fd8146f2a6d3a8310ff31aac443af6f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| a469977233d80d22a2cbc55e9aa69c2342aba3860dde5e8292cc917f5b1d0435 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| aebe3c7eb7b68334bb874ceb5c37a49695536c1ea680d14ff42d1ce45a25c88f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| baef04cb0dbd47882de14cc8aafc15e04fef3790ae609f11b34e515972b02d82 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| be37433888ee828ab1069291b44147c8be903ca5af2280e8c7eac8ea7ac1bf34 | FILE_WRITE | SHELL_FILE_WRITE_COMMAND | APPROXIMATE_CATEGORY | FILE_PATH | 2 |
| cae2d0506ee84653f0dea5f5748315ab1c89f240505402392dcf55d3ccc065e5 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| d026fd2c169abfe4ec47dc06f24c39a962b8eb6e08d37f3d77ee60ffe8cfca48 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e46bd52d522de8273485b6e376d6da00bae1d6d78cfe7c0f601a5235ae269f87 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| fd9ce69ffe1e2c153738a3339816024246482645214cb12514f85a1733f6b375 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 1a46ff168bba5bc0b5f1ccee8cb0e56c561b29241f10e4549fb9395311f31a5f | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| 1ea7f87630b7b3c392aa97d04578d6e81c831f9ce2e4fb21536380fb3e4b7929 | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| 28f174c7f10f127550542d911aab0ab8b8023e2c7300f8a879e205cf84fa5938 | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| 392b6aa1fc31e5001d05e223c1d8141974710b16eea855d0ae0798005b4f102e | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 522f105da11a1a4a3240b1d215a0a7973f4017f8fe7c6eeef257dc51c17f731a | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved"] |
| 72e6d906fba7213baebf375e9f2e5e43878e5c6f389735d5787a183af79fc5e8 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 7c476476b61fbfa19fa2cae6a3c9a00a105dec2250f88b27da51a94bb28f002f | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| e715a78fe6806b983d92b1b04cf215bf1b0488d8d18f90c72a11533adce01976 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.