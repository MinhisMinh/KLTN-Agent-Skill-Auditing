# File Evidence Report: run.sh

- case_id: `rsa_7e3db507f46a8422582f67c8`
- relative_path: `run.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 11 operation candidate(s) and 2 flow candidate(s). 10 operation(s) remain unresolved. 2 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 20 | 16 | 9 | 2 | 3 | 0 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 1c2729e0562f85de356e30024254f8eca718b4be0ca252193de7decd3ec58ffc | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 3f47587832d987e28c45696f131f3450b345b12a2c103517babd20f081de4e7a | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 4c9d0d6461ae1948b7e5023382ebeea86a913eb1e06a43707a2154be57a2ff27 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 4e71edba42f022b7e11b8eadbe8dadb836b89da93f110ec2671e28b507e9861a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 5bbe0654ab5fa7221addf52887d618f43dc951db104bba64ff85c7e01681dd1e | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 692826bc91b18bb0394ac79eb6423d99d3c2531e67eabf59b57ae4df761904b1 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 7685b6c33c110b0bb62b67991f2cabb8c1218aa4780bb0603b642099e321b838 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| a1c7ce3f337b8987e1675dd70f4e28575584a1c3eb64c981d7cd5e3fcb8ed7be | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| a40a5c55698185b481618472129d0fa0bea42d12b1b0236be59069254cdb010d | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| b24193c4ccb000fbaa732a6b5edaf20581af2d0282deaa01bf427feb5d4cc307 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| dad5b839a628b6bb95ea134cb28fbdc4d04a42bc3c4f198510938dd374a2995c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 22112c7dae3af9ccab2b9490515ec46029c3a4ffff292d945c5a3fe84b7d0430 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| b4fa85781c7c6a168da484a1b5c8b811fab8f1a4330d0e0a83ab5aaa69f91dff | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.