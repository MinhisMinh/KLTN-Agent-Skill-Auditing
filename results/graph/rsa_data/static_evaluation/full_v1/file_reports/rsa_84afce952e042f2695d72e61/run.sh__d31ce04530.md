# File Evidence Report: run.sh

- case_id: `rsa_84afce952e042f2695d72e61`
- relative_path: `run.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 26 operation candidate(s) and 9 flow candidate(s). 22 operation(s) remain unresolved. 8 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 39 | 30 | 23 | 4 | 5 | 1 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 0c3eb902c2fb0a277c035a15b1ddd3c9799986ec68cbeac6e48432f2993cbca5 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 0c9446d6a4b2aef6ed780512f37fc286b55027e05dfcfa5b63eb46fd197f3aeb | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 13ceacee23267ac6cd09944c67f01d7c58784167ed27a21901a508ac01b92336 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 1a1f2a873f577df29c9272290292abae87e009e39e9e0cbf9aac72c65f65d57a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 1c8938539ca4a6bf89743ed538b02d86ba94567853de078478dfd6f02e9d0e11 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 33e1afc215a4015019261ffa3da3778696439d7a0eefe9c142656e6fac29e618 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 3622c3988c902156dc1c670900af9106c856f91ad6926ee51f6de4da9219ce01 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 39dc644e3cd175b630b871f98354bceefee834dbe01ea66a64ec1cb211d3587c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 40bad9003e4495b266b7434fb1f197a2c4114e845689b4cbbf05b4030b22209a | NETWORK_RECEIVE | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| 434da9ce8bb46939280d1f48c6d36ae53ad5f67e696dd31b2bd08241d20bd580 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 5844c747efe582a9f1c15ebb5a72808931716a20d822f3ac23b87bb3e39e6cc1 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 59733d192ffe8791d2116af6b9d6f0240a16e7e9539026a461eb6d6b954d36b5 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 631d6a3e26781308ab079c95bd460e27a2bf6f7e242cea4ba0ad91c61b739694 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 6ccbfc8895376b3d6d97f311758793488078dc46af380fa3dfdf885f9a3062e7 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7616758f0a3136c9dc745d9abd476351c89bc6cbeafa15d0a1aea618e6585158 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 8e707c7abfe8cc4f417e70765706b7c6b8a5040ae7eb2227bb09b8b09181867a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a583b28f48505741528adc8af25f5912be15712570789fcb75577de421381741 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 1 |
| b404c8830326e612de1618c3e7463d9cdfa3f4bd1d9ac7a94a37175280baca13 | NETWORK_SEND | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| c85bded9790f0988f996dfdc5b81cef930463659a7ade3d23bb95bdc520a84d6 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| cc4cb2468c99be6ddc9f19ffaa1b15ed7e611f555010ff015d8a49cceb826796 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| da5eda30066d4a37e9a8a4ff60da22ccba291be2d76b35582c6295c800f67b32 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| daaa340248873e5ffdf512f39ffee93385b006d09e8c5ad7d019b63f45ad2e2e | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| decc976fa8683204bf8cd071d29d595aafdeb089127d11e0b095d2cacf6c2dc1 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e0945a79df5b5db97d5b2a8727ec3285d8c743f15cc0d8f9331cbd217da66752 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| ee72a7747f0faa6580e911d256c06c74c9d68a7d8220f45467a4ad6a1f21ccca | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 1 |
| fbf7ab1bd0cc8c2eb47645abf2cb8737ac9bbb484838fd4a50b1c97ba93e92e9 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 0f849efe5471c47ed1be2146adde1cf330128c3074aaf24326fba42788987dc5 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 17fd437110a897b0996072788ae9d148397d65d2f6a90008871267cc0958577a | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 262f6a5b323d35d2b7fda2e558f61da9571ddb4cb2c55ccce777992aa4d93c47 | FILE_READ | FILE_WRITE | STATICALLY_SUPPORTED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_category_approximate"] |
| 87fc04bc85afa9f8a4e2534ab171bb55f069429d8fabb0d5b7ba275c96e4538b | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| be06d62279aba0d3b5d92d4139014a6346c443de5d4cfe88e4bf9eb1ce1c657c | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| c6609c240f6f7df55a3f005e260c810957d5598d20a0633a9c9d257c21cf62e1 | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| c86f06ac326d32811748da6224c1bfb4fdb2d5ca4c0370d6b5307a1537f2bd12 | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| d8eb6176167ffeee88a29ba1a901a2324f18bee8561817cdf0e6575dbf59c5e6 | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| e49c0ac3e020484869124a6b6083e9d6ce379dd5f693d81f62b9df425d788a34 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.