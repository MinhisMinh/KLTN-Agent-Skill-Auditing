# File Evidence Report: ping-check.sh

- case_id: `rsa_4377dead77e3a706db621654`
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
| 0e88e9a4b57fde452d2063a5469f06a9937ed1dfcd859e72a2a3f0564774cea6 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 36707f44bb95a6b80f6f5f3b149b503ed4faa7344ec5910e23185bcfa7162c30 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 4f8844594ee61b4687981dfdec6d00967162354b91174a9d4747267e1e61381f | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 0 |
| 6322ee28eec0c5ba8442d71353dc538e0dec0e0f52958d0b14b62a5cbdf5c299 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 6c459b67c04b5236aa77334cfedd5d836f911cca4219d9027a7ba5b48bffa68c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a2961b8b5fbd9ac6e19bbcc6e12d2738bbdbbea26628e97c490242bae5e55454 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| cd836d44b10ffa53da6f70eb30ce18be9461f960ab4b0c2249953bd329ffd533 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 8bdc52d243b2361dbf6561dc9bbe6924f93765e093f4eb941ca18e717589ac60 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 4 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| c6eba6ce2f589efcaf70c183f9b0eb2cd78e11af5bddcde9f09967e6beb1f38e | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.