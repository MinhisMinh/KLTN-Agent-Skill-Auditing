# File Evidence Report: install.sh

- case_id: `rsa_a81107f9595ee6e53a4f2ff8`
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
| 087e89d0a792601bb31a2343365110800b1491d4c1257a873ff9c4fc6b8d27bd | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 1e1fcd69811c50cba3a68df954ba3307dd31e1bfdf2845fa2860a635fe92b96c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 27e79428ae00854774cb53c3967e34ddf11ce88a6d7e5c6e43c5a31c7ea4131d | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 30ff81b20b7fbe9d17a158f8ce896856f67ed98b21846b6a2c8aa4d3cef41e91 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 68da3320d44c4bcffcc0412da0b465ab51fdcbf4913586ec49ab3e1f0096ac0c | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 73e3cd832afbbcd8172946964c61ce012dbcb6efc9db8ebc0ef66f423f456b64 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 741f1cd3b3c6f9256fccbb4734cdbc950552601c53638ed52ebcbccdbbb6613c | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 75e022b76feddf56f8be4f023e4bb88b4bb334eeb42f82393ddd4d6f4774d4f2 | FILE_WRITE | SHELL_FILE_WRITE_COMMAND | APPROXIMATE_CATEGORY | FILE_PATH | 2 |
| 7decc40ab6002f930c8d2be7b8db5367316a84a2524eb3c269950893c964b0e4 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 9c75d8324e50c1e73ddcbea8bf5338bdc6ce74ea4088ca066784bd856146b3b7 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 9e8410f7292312efaf5b6f0d6c4b6f46738898a183e065ba2885cb9ebe74a625 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 1 |
| a2a514242a58a335024e9751aefffe9872d687966527224503d5056d5a252de5 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a79ec84dcd8059ca71d87efbbc290b40f36257e1c486dd83933856e83734667e | NETWORK_RECEIVE | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| b4b3102df8b0cfd7aa5f4fca8e81c5719fd44ea12cfe0e5b031a22f2b63d53b1 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| bae815dc6991e05520222976a0a65ab37b8dcedbad5f6acfeac0d7e04097697a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| cda2c300fc5624c16b02fccaefc3d957ee300fae70708270527dfbc88414f657 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| d7cb67e61ff85e5308ac7337a5c92d86f0cbee100638ecff98872d97285a30db | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| dd27eae50dce96eaf2eb3eac23c918dc5fae9620c6913db260b6ef8837577091 | NETWORK_SEND | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| f230f50384fe14250d57051b60b6986dfe12e0d96af4b11bd5d2515fb051b416 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 1bc6eb888dcf6e523f254d26b1d5f95259dc9e3e30a6509b815141bbeae2988a | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| 345931cea9aec517d38879ddfdef4c976e9c7ecf07cd7afd0ab6d6dc4e3751dc | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| 7fd0cc4f7d54e1172bcc9efca111b8e91369d69a03721b7e2aa006de7e459fbb | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| b03fa4680c42b15bfcfeb92a5a4a82bf4444c8b694ed0faca3525a15249e0800 | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| be2d35768101d27a7296643211fc784c10c7297865e59b7e1a5e624b4000d813 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| d1dbae055ec01449c714ca49cea634f5270febea2681373ad3b754990d7aa733 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| da5e733b80bfc75f30bb18b3d598611d9ef9809e892917455d377886bbd82968 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| db0c948911a80d519d2fb4850ee8ddc640d64a0f9a3cad800e349039ec6ba606 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.