# File Evidence Report: ping-check.sh

- case_id: `rsa_8e3effe67cba18554a60335d`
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
| 36ff1eb1b6dbdeead83f92905ec0a114ea615ca60f9bdf093158b702f0204dd4 | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 0 |
| 4b63ec2765bea189a1092e722742955ada4236aef146fe2c3c14524c4ebbc569 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 4c38257af367db7dc327a07eea9d709428ace74fc5cf887347d8964946360683 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 5b3771be1ba82a70d2fdd677f90a73055ea81cc68e020b173c1d4fa382030534 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 5ba239ea71512b81e26a0c55ddfba6107d070e81adda2701a41382522421606e | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 933eaaeb5280c7a93b9d5532e80d9f454a217164b22f8da334f42cc31c5e27bf | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 95cca5b2ec53092b29d24c3064705ed83915f59135e228c144c08ce849ba04b2 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 74ae4ef6e7e19cc56893f2c18ce008afed539be680b1142ee5e9b3346141d0aa | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 4 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| e513a8e6e2476a5c504609cb22347daf1d0b30a9fcc70e7f2daa108512ef1bb0 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.