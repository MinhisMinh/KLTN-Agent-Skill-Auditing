# File Evidence Report: ping-check.sh

- case_id: `rsa_b0c86c126f7909d1f952bb2e`
- relative_path: `ping-check.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 7 operation candidate(s) and 2 flow candidate(s). 5 operation(s) remain unresolved. 2 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 13 | 9 | 7 | 1 | 1 | 1 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 395ddb135e698da4955ab2163380733ab6cf79b35500ef4b3534e8a0ce215c55 | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 0 |
| 8732c14118a454767fa6f18719ffcd83a6b80387437d319600c2f2b43ad8ea26 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 91cd6de69bd71a2ad25654ee08a09aaf5d8c7875f43666959cef69850ddc64fd | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| b162d689db201db42fa1fbc902b1cd8824e45d531a73a841a7933f066782583f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| bc3ba5d9105d169ec914463bc6c75fa9c289d88ba91b3c52bc60c1ee3c268c86 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| f302ea0faee455d9aaa982398c641ba0cf10d05ba07018988046e87405f8a343 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| f802d5b49bb2c99924c669ff35abd13d9592e873abfd4c7597c63c812b81cc7d | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 03cee8cc5b78934ef352a485402380abcd9ef38b6f9b5933754641d08ca07fc9 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| ee1325ca836d0b3767344511f55ab53d3f665a4dc33395584d7a77576e46950f | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 4 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.