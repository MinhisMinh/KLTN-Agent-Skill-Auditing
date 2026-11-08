# File Evidence Report: run.sh

- case_id: `rsa_128349fe49ea3385fb865546`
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
| 1aae60ed74207838f449b043d2709a9b4047ea6a164327ea53e9c4655708034d | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 48e942de4c220bfc25c34e4b14aa5a4a513cc12bfc0d8b169edd9dff7e8de0c6 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7050f07f0d88e644cbfb81addf0f2488d2e6d3b16eaeb03bb6197b7f20430671 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7baf551e9fd701294f8c7806df318e870558a13dc517afc66e71547464a1697b | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 7efcd5e010a2edcaee3a67a5ebda2246bb9b886703280d38890ad0353af2932b | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 99c49d908c3fc9985e7d7b7f6dbc3ae70748f0dcd95ef42517b059b8a98fcc79 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a46307be40bb96d48cb73a8ddb3b8f222655220f86557c7c93e15745fe2344aa | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| a4fbf1b01e4fea2b0c9ad56ca462d8c97ad3b1a6f6286975706b77bc93e0599c | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| d68da492e2214da3e5e1963695b411075471ce90667d5fcbb29af2c7b7e96ace | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| db33fe0fd5fbce0b2fac20b54fb274d62487cb3a0c82e413ca29a7df218cbd68 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| feac4c388881ec917af0b5d9c6096ffe1af5f0f655a8cfe53609238d268a0c4a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 2267088b9129e8795b33d44ebddac8ad256a7310cd59d9f0f4f1083435cb6c73 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 4f76bd2ccb3d930ee8a6b3bb91535544fb8ad4cb1a852e616d7fe01930980574 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.