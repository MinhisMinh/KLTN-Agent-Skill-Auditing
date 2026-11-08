# File Evidence Report: ping-check.sh

- case_id: `rsa_cca5218dfb5250d03865a168`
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
| 208062aa75f303261069667978ed899b66fddef4d7f450c9efbd34d67902747e | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 0 |
| 259c4543e2522a86644a9313615432b10e592ff6e42021513ad45ec15b1c75c8 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 2a1b128ed5f370c0621a575c842a8a00a9fee7746a7266f9c33ea7ee34c824e4 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 41be82c9d9756b1a7d329abf54c40db439526fc5e7a1271919edafd562f8f57f | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 6dae2164fcfedebca9572a53bd3c473ab36154579e3f174d4445000bbee34851 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7118b603d09c31659ce106d1b8cb6919b93d4e2a82f79f59e4629c9950db30e4 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| e27546b1885fd455276d7f4bf0ce6e7de66dbff3f092c5ab35189a34454d0662 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 35f9658b0eb0ba827031624237b95454035e3ea308920ce850465ceddd895bd3 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 4 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 7f21f8b73670beb333b494e49e7ab4b3d20fbcca39719ccf71566a1b02cda95e | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.