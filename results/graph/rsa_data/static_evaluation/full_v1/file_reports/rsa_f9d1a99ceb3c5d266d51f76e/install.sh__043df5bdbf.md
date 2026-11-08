# File Evidence Report: install.sh

- case_id: `rsa_f9d1a99ceb3c5d266d51f76e`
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
| 1a467670acedad063b91f1be6bb124a5f78c09ef03d129f8a0ceaa72a632e09f | FILE_WRITE | SHELL_FILE_WRITE_COMMAND | APPROXIMATE_CATEGORY | FILE_PATH | 2 |
| 21df7c2473c83d25d1441974d41fac0b6d04d71c2f99853cd4386c9ae1e75482 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 298164d173915588233fee97e35ea695eace270257b8b682ce3eb0ba669dc59f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 2f71008b594e5df32d3a312c3a507817257b7a8c239dde5ac81ef0b532dbf06f | NETWORK_RECEIVE | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| 6e43a461bbbaff1cf610e87e65b9b5614fbc057e3f40578a6bf9e17b94d30166 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 9414d1c4ccccf0ab8dfa67bab1d5af375288d26df5c97ae53c3d2ebfc96d98b8 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 98a3c819f5813b5f7d154777db326a9aa65f78dcd012314cf60dbeb90388eae0 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 99463f522a1d44ccff283558f1379135c22b9ca44ad8b09968658413789f5f4a | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| b8c525b6cc17933c113c57b8fa35a543916a7c100f61bec32fb0083e1ebf927c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| ba25bacd609c4429de2ee683a1ac70b0903a8096078bb61d16e26ea7e628d5f8 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| c8a3133fb871f679c0c608fd7935623bd35e37ec5d6695c268c7af5120fd70e2 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| caecde1ff8a213ce7412ded5b3db3cb2a226af982ee70dfff0c3654cfcffa389 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| d641c6902587bf4fa1d599446a8778ef2c06207dc88e9eb480af049f458bd0ad | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| d962784a01d7cc9569a535726b9fa1b7fca741c75aeb37efbbf7f0ae2951d66c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| dc0bf5316dff142508f1953db8ba83e9cb00ca5d84614ea39b58188ef3be299a | NETWORK_SEND | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| ddabf535cf181bbfe37c9e18f5abd16790e23b73320f19619aa4454fc4f090af | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| de93876446db1c9ba83efbbd9318a0c0cdf0f1550aa0336651ce297c737ee7c5 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 1 |
| e64e96c8d2aaf4dc79d53dc2a87d819f082190a70bf42731894cfd892a78d767 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| ec1d144910e48244d460988ac4b2fc346438f14a91f07ff6b351ed34cd974200 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 12fb0240fef611c04e9a5b425aa93bb6b3ce19c649509b6e7e23f8d82d4828ed | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 8c345e55bd71675ee675aa021a633e5ffbdfb8932c1cdcf3e95c2a18c1fc7308 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 928d4533fa4b0fa9612cee3f0f7a325f752a855d6bd60e9abb0a93dfb45472b2 | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| af36b2706c199aadb111254f0816c18d1161b9ee0514f997b29ff14d72f5c7e3 | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| c11a316359d1141fe9ca2331b07a0641568d0021ad57856fb215dbd81ce90f6d | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| c18ed04ce11f97a305781344cb694a3de1a5864b70e3baf9c179c2ff69f7288a | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| ee47ef14b29ab67c6b7e905831ce408310e12ca59253b6d5511f84d6125ca24d | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| fc22268e88ca2af42ec2b3c9073e9a61e7eeacfe4cff959f4b0293c0cc177b61 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.