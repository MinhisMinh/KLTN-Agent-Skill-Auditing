# File Evidence Report: ip-info.sh

- case_id: `rsa_160615b7694c6a87b2d05434`
- relative_path: `ip-info.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 10 operation candidate(s) and 3 flow candidate(s). 7 operation(s) remain unresolved. 3 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 15 | 10 | 15 | 2 | 3 | 1 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 16fcda3e21ba5e167d6810d18edf83c34d104aa31a1ffae506f3cd065ae530e9 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 2c9a2829b6c227c43c7b1af574b2ddf0f81be57b09e657c434b5cd82807e751b | NETWORK_SEND | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 1 |
| 2ec5f51e92b5c2b3cfcb653d46030f3fc112b52dee867a48e217a86274b3061a | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 1 |
| 3daacc8e01ceb79ca99be0d2e303be01b41a0e073debca4b272cb40ba20fe299 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 51775bcb3ddb5926cacf178270bf87bb8ff5df546c15eb1afdf3939ce5e08947 | NETWORK_RECEIVE | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| 543152a87a97cf74819cfe4039d491352e695bd3ed2fcd85907c99cfb12c732c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 84466bb91642966baec534251ad7a41c005e1b5f07887d45acb5970c24ad9c12 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 9904052f61350cde2a8a3e15f7b655a3d31850a3fd109a03ec39772ce378b79e | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a9ce6bdffd253623b70dcf488abbf1bb8ccb72fb83a0c3e69d0201a4dc46afc3 | NETWORK_RECEIVE | SHELL_CURL_DEFAULT_RECEIVE | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| b95f3f472885ad9e51d280bae22c1fdb304037b8436217dd05ff61e8ab688eaa | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 4eed4957f7af0ca7176faf2278f2198c175488c43998576bf4159fd4db845bfe | NETWORK_RECEIVE | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_category_approximate"] |
| 771b965ba3083fb02eddb32da60d1b3ee4a8c43ab31bab3d14517f14e223fdde | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| 8dc374b16aecc7509e4defbb2a42a4db8def36f435c90518fd9c0835acf8c018 | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.