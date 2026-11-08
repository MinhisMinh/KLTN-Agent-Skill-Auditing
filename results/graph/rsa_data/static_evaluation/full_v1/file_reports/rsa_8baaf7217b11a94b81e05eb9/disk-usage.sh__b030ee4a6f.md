# File Evidence Report: disk-usage.sh

- case_id: `rsa_8baaf7217b11a94b81e05eb9`
- relative_path: `disk-usage.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 15 operation candidate(s) and 5 flow candidate(s). 10 operation(s) remain unresolved. 4 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 26 | 19 | 21 | 1 | 4 | 2 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 0635059647cd20bc03f14053b4c4c48708cb81e7e6577ea0b73daccb78434ed1 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 159fa7106ffbd9f24e978d7ca85afb4755bd86d756432c2e40d228f73142455b | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 371332a7ff3e789d5b4f01b0d57a5a3ebdd14f34ca06f1ec6bc78dd43650fe10 | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 1 |
| 428104efd0cdf53a8e9fb6f6cc8fd0deb2bc357d9f59207220d197eaca8ca786 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 59e4540d91afa9a0f37976b3f8dfdfc84aed37e06b7a6607717b744690db67ad | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 5a6df17cf53ce28196a00d2122d2db4aae601a84e24e2e85f6267215c9ed5dd2 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 657ca3fb682bcf9c52e42572935178379a4e9d52eed9aae619c8b5bf44c6fae6 | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 0 |
| 6a7e2433ad848f7d21a1d0e177c3a11dec8f900150635a10eb8c4f0adcc36c58 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 8d662d102d2d47f77d92f372ad8b690563bdc495ddcfdc053c16a5339412db6d | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| bf1de5b861dc85a7912fcc5db10ab6590647f6f04a3c0fbd5efd3ffa144d5e18 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| d37ea4f52b49e7e0bcd5f5c9966b353b6c8fdc4ef55e89e6dfa8aafbe52de397 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e545f2edce492195408b268834daa7c5f07046c3d33e4d19eed52b7037eb8700 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 4 |
| e7734660f5e05f573d3e64ce0406c940a23325a3dd587e7da1eec8f7cd134631 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| ee919fbf4d992590c220b5bf3a5dfbf21217850f00deda94cce53e91d1f0a35f | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | DIRECTORY_PATH | 1 |
| ff8a944f6cb4cfa3a2d9bc5c6dc23d7213e3024857614056e697314581a22c4d | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 0c88eec90b570d607fa94113bdea8b683cf215191a269432d1b200e1511991b3 | FILE_READ | FILE_WRITE | STATICALLY_SUPPORTED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_category_approximate"] |
| 842c1d8ebe358d1f5ca2673ad5e7e28a64e018b8d685bdfec1ccf57e25e804dd | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 4 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin","unsupported_shell_expansion:concatenation"] |
| 8c41a75b84402fab3a02dab981aa9baf45061fb9dc2656d02b045af780a1adbc | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin","unsupported_shell_expansion:concatenation"] |
| 909a3fc618df0eedc47f218b5ff83b8375eb1968ae6f4fe33e77cc62d4389e57 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 4 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| ff41a5cc9a9f53f494933c76a8834fd193826530cfc5dfe4617c6ac8e00220c4 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.