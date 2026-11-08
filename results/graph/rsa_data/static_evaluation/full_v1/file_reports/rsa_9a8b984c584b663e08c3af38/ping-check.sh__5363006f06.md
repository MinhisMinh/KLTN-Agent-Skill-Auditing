# File Evidence Report: ping-check.sh

- case_id: `rsa_9a8b984c584b663e08c3af38`
- relative_path: `ping-check.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 10 operation candidate(s) and 2 flow candidate(s). 6 operation(s) remain unresolved. 2 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 17 | 12 | 21 | 1 | 3 | 1 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 2ddc8ee29425a8383a788f3d543d06c8cc7fb9294e3b91742f4c44f3b9b2679b | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| 564b1388a3cdf368b7ce73d489b2fd1e449ddfb6bdc22cc48dc1b775f63aaca9 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 0 |
| 6f5922db63826982a1e8e842da88551b99f3618f37c15f62746046a299ae49d1 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 77ac8caa2af73eebb398c5626cfc6a8240b71c72110c40363e88c6470ffc2bee | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7f826b78dd18d852074e347dc11338cabba9a1f4ee35feb53eb0b866544a7545 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 85e78d4246820e3377b6d5ff55ff11f74b474d47d92e9d146bd88bd233a07958 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 9ca3078eec7fb87b2adc8b0e8d718cdc3eb745a4a1486280ed1fcc9fa49daca1 | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 0 |
| b72e5a031b79ace35ec969bc0f27ec9af277df632bd15b96741362299b57db79 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| c9f30af46a7fa122b402a41bf411ffa7bc0110429ba03779249e5c31a84144f5 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| d93a2557d2666ef4f074773473e5d040ce4008b96c8302f1e3944b17d33d9d76 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 9f5413c6cba644342f0289ff6eb5fe9050ba66e0076829d810c4d8307a8787de | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 4 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| a4a489a9f66086d222d07bd6cb3cc97790df248f36dfc4f26d8e67d57b993774 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.