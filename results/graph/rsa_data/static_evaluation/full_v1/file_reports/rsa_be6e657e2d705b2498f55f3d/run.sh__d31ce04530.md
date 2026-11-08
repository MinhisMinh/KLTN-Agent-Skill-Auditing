# File Evidence Report: run.sh

- case_id: `rsa_be6e657e2d705b2498f55f3d`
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
| 1d79be114def376027f5f6544de112cb88713a0ad1aad56baefa8c60431f6fa9 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 1fc4125a50b1432c73e09cc69cdc835b0a13ae8e23f5385532dcd9c201cb15fe | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 22e1fd4b7c36240f8b82788fb59f69bbd4168b976caf847f3cef17bf967c18e1 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 2ff01c382d400bedbe24d2eadcd2e38c7abf1b0e99c84a08b8498eb1829f03cb | NETWORK_RECEIVE | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| 45a3cb43d8c270e15eb725a0e46520e2502aad55f642655211c696cd5b40ed79 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 5434b0bc947b6daf20a0aca96f5dcbe96551ac89d2e81bf3dc81c037298fa2e4 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 5c0099b6f857ae9e9667287c34181a37134b7ee41ca6774084dde06226c6c8db | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 5e631509186154315df861c7bc1d31860203cc5097af0245e07374eb8e5f141d | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 65ab41df545f3d509bbceaac0a9299e7aa8f9f279ff0c5e1f7caf3712177d38b | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 801de3ef3593e0bdf3405564a293af044e0cbaf8f8275f5458950f8919fea604 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 84281da1fc12d860eab2907a5368f2f39eaa3ced9a8b7798da5e38fc5547a719 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 8af088988dd1736e75628b69f9c369faffe79a7b0d9c51394376ddb2d3e35649 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 8b3e928c303d1f2769bbc3e87960e2afd7469d2f3a9a993e6dbe12e121f47e83 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 93def4d717146f4d70d8558cb213d707e04a80e7a44072a8a2400d63af41d0cd | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a0fde9253e222b5bb8be1786508784217186dffe1b0ea7d6fc6e876592ff0540 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| aa5810692c5427fe17dc43543ac2a73ddd7082ce0ab508228c13794accf248ab | NETWORK_SEND | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| b982238613b844011bfe81bfd3418c947a10b670394c42aedb56ae8ac71a2090 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| ba1f9e8b5d9fd13c17135448da58028ce44e4911d4e95849d3b6df6e9f419bff | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| c0c0f8b0d205a24f162b1caf67cdac2e95aa24a000352380265d9d02e1bd42f3 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| c953a0a6564aded59f57d3c3abe98ffbd7d2cacc2d27ef95307a2de7ee8d48aa | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 1 |
| d41852897e7dc4032f3755e79bc4ed3ce7e87f7c14540a924b2f12f75de22527 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| dd1ed047d20dd35b514751a8983a513da4307b97e63cbc3aedbcf65f92b38685 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e69f0440fe8f3e880d5e871295445d422ca7746a494a7cbe151ec61211bf67d1 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e9961f3d7a516ccf83165c634b631897d2ae705f979681017d9340cdf64ec41d | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 1 |
| edcbdd939a1c441e8ec8af5875bd7e22ea77e255611fb418574c5e994a747988 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| f810de6f7c2425b89887b7e18de1f3a4733ee06ee42fc8d8e35b38150187611c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 304d2cfcab6610b59f44c05b102100872d813785ff93c724effb2e60145a860b | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| 42115bc75e41a1c88452377c73867134941ca98e526c7e95ff6f1bb35efdf5d2 | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| 8747fc0a6917665ef0fcd61438c51f14df89a5aca63ead4b02a09b9964a703ee | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 9e28754d5aea542392375367fe6ec468cd4aafea16b586eea01a00918a1dd860 | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| ab6b4e6160b835547316a4a499a872ec614375c29be5b73601049f5a92c45477 | FILE_READ | FILE_WRITE | STATICALLY_SUPPORTED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_category_approximate"] |
| c3d9a8f83539b15b294202f5dc1e234e140bf6f49cbf80143622c4e4469a3d1d | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| d10887bb1604affa8f46b1596b34b559b1db1f9454fa8d9d68509b2da26f6af7 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| e826bd86cce0102a4679c7d3fbc8e71c73373667a0da7e13bd36043e38358b8b | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| f0c66898c5af7d75211aea386234ae218b8099db995ad4bd4ceb425a1aba90d4 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.