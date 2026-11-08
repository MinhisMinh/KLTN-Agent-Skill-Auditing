# File Evidence Report: install.sh

- case_id: `rsa_358ea38727741294f1c42069`
- relative_path: `install.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 16 operation candidate(s) and 5 flow candidate(s). 14 operation(s) remain unresolved. 5 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 26 | 21 | 13 | 3 | 5 | 0 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 04accffffb1eda25f3f1b25c1ee2809ef600e86849a29b7468bb3d01cb3f8076 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 14f2a5f6330ebada97d1f686ffe0730890cbceeb52a03a40b5aea9f675e52def | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 15bd9821491c3ec8619fd1c68438cf695c07d07327855e32f7832996fe59e483 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 2caee218ae5c018faab14a60fab9fc6c541d29b13fbc41976bac798e0dea7876 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 1 |
| 334220b4d91cb9324ed2796920e636cdb46a8309c7b0b9d2713a2a3ce350a6d3 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 60eaf505eb9913e38f0f993fb2b4ac735915ab813e3eacbfc764b4d63073507e | FILE_WRITE | SHELL_FILE_WRITE_COMMAND | APPROXIMATE_CATEGORY | FILE_PATH | 2 |
| 63e0bc6ef3f051c268cc8538882285f7003a087cfb7bd33f36719cfe78dd2d7d | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 64b65eec896c174d8c05df80e5e8abd121b7e8c5bdb73983f636fa3f142af25f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 6c483a07bcfa762cfbad573d5fb63da130310b437a8a3abe7c7966c64b4ffb00 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 74369c414f4179e5619e65288c33b34f9d17c03b7525ec49f85a50a1ff8a7f0d | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| ae4f5108b223d39ac8a7fa9ce7c8b4e0bcf9dd75e5c5c6cf24404e9aa4fc2ee7 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| bf6e36515c5f439f8d7eef705f594bb395ca6c0d6bb766750fda4113cb272bcd | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| d427d4432fba757a380f925717dbed3f1d07c0b8174e7f321b3cf467a8dc6ae9 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| de11d32b236413caf808d63850e6fcafc28e94a4cee874f7aad308744c408930 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e71617631acff4468ec9b3f7212a7b2912d5906583d9f389443f0c51aa82aa9f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| fc214232d2840f306cd479d71ecaaeb0e177ade0d97cd5f42e2a79225d83264e | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 06cf25da2c90c4396e61ad4ddb17dbfabf51785174a7a0a048c6beff9a62d074 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved"] |
| 19732ed8d26fda1d860cb1fcc800b45c26b08a5a4f78f667bcc178962e12e5bb | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 451814bc0b7913e503d39352d9f7e0fc6d3bf55aa4c338cd574a07d4ebde7da5 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved"] |
| aade00335b06f34612868bef3503a6f2bbdc17a5e58dc138c49d10fe075326ec | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| d7ba2b7eaf56f746ddd25e26797e86acc862d90d18ba6cdf5bab67c8c5543af6 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.