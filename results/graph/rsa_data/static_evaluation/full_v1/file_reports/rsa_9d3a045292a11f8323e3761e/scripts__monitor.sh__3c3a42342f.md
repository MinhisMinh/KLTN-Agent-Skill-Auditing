# File Evidence Report: scripts/monitor.sh

- case_id: `rsa_9d3a045292a11f8323e3761e`
- relative_path: `scripts/monitor.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 13 operation candidate(s) and 3 flow candidate(s). 11 operation(s) remain unresolved. 3 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 25 | 18 | 16 | 2 | 2 | 1 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 26c6b424501e9dd718af1f6422f43d7b3455c7a3d8243b533656490607138e15 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 2fdb2e599def1275433ccc4d02fb1b04b57a934039386f08fa095b22e6c22606 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 31b000ad3a33fcfd42160d675451a575a690b53bd89fc4767a168717f66f954c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 33a63add409f31c408d4f8dba4e0446d14805b8f2917595eee5398ad3775d661 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 3cde050c124d1be2086a65a8458458f1f0dfb6bed8b431919d57b92015d12f69 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| 4fc730b57f1d10b3a6879fc38c64e44bda9507a8d3873cc0fbe8b6a780a65e1b | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 61881b198b35e0f4c679bab400dd193beafa3040f39b74585da6a81d001db3f3 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| 78bc86b465028396236b48afba06e22178f12da4dad71cea85683f99a75e7f54 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 8c2100aa519d4a7fca8e2fe5a87353f28862f21f1285a7b94839a71dda3ea7d5 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| ab82f25d7a594bba93d21bd6f9e58f63e83f713ad203de8f906bc166f3af487d | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| c9f0fb92dd7d5587bea21ed50d61be273b6334eb87b02e0111f3fd73890fc783 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| cacb88a4b1219e152c061dbfb871a384fd4ca755dcd5799a714e6b2008ca3f44 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| d205e0922a0f040c08389f361d696adf0208e4af4cdbe25a4dd820c56079378a | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 7407c56cd3427032f1e306c53ef1c194049ec84aa864d910db4eea1a09160bf5 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["shell_command_output_semantics_unresolved","sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 7ab220e44ab4d380ed8aefd2d2eaa483b91a3362d34155ef24304491087aecce | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 4 | ["shell_command_output_semantics_unresolved","sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 963752c3618b794da749ef9230007ff7a03950549e7938718ad587926d970166 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.