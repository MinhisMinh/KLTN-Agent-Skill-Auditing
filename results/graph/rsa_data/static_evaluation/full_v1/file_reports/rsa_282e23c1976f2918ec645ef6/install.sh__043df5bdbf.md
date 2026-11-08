# File Evidence Report: install.sh

- case_id: `rsa_282e23c1976f2918ec645ef6`
- relative_path: `install.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 19 operation candidate(s) and 8 flow candidate(s). 16 operation(s) remain unresolved. 8 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 29 | 23 | 17 | 3 | 5 | 0 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 029d4a16669c6891f41f5ff6ad60c63fe9dfa8826afc563baa5f2e9da0dae32b | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 069609df23c945099f0b99a6a64133febd12d1d9148a515e04f834f46f41e2c0 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 1 |
| 1552a6912a17421da952b15c680eaa70755629b90ad24fdbc5fc242c715bf514 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 205f7042718a87e100d0149af28e562a64b5f1efbf248e84416b84220c4f24b7 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 212ff721c32dc989d6010ed82149ddf716e6519aed932d931b685599192d0654 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 22a702c8802a73fc8ac4e8b6191b76fa2fd45123624e80a1517591888dd74ebf | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 2b9b27c3fc62d83c89b077f31fd4b7bbfe6c37c3a07b296d01722777f759ec05 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 3e8b02cfbd1aafae32db4482a7d9b8dd001db30a969535dd8803021ea39e933b | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 5c74d198855efd0f086c15592fa2d494d1bc4f5f43c2b0c39982f45fa2524527 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 68b018221215045cd92802e43c23c85e304061348e6f37797eee27b7e9db15ad | NETWORK_SEND | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| 691f25ea412e3bbbb5cc060873281a61d4c4bd0aba3131cac0b4729d5781729f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 78ae1616acc1b80dcab2c158a3106a53c3b86e5d0d795377240adaddfa2ae00c | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7928ce63d8eb0d588ee2da8da9ba5bbd355877ba1c16364cd8c8ca3471ce32d5 | FILE_WRITE | SHELL_FILE_WRITE_COMMAND | APPROXIMATE_CATEGORY | FILE_PATH | 2 |
| 7edbdd653d726dc8edc90eb484f175350cc07517e3466acb62e20bffdf2b8e41 | NETWORK_RECEIVE | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| 96021be994c792918e850fabf0c2de9a26a9a41ff32e70d8adad7d185d9dfeef | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a99cfc9bf742b908ef5bb116484ebedbc8afa4b24303f024edd42408cc4a1bbe | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| aa859da533b1be92f7bdbd3a998b0e3b0780291b324938357ef48170df069168 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| add200e028743f1a54f99b7708439fa3f5829d5b2a043d7a6f54884c228a06e8 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| ae890809ab8a973d2f40fde7c45424a71c98b03916fb8091c466aac745ab397a | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 0089f4c2c74da9f0452192106e39588a6e2871859308e2f914de65f029456c49 | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| 19fa7ad361b3bba94ca0f8809fe4b9306e5bf7119b2695e6138a5d377784be3b | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved"] |
| 4881e568edf929ea042feb59f3c801505e18f30f110a2647c9aff4d2a1a90931 | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| 6cc2e37d55031dedce150ff26ef8b9e43475e7431c0059ed06aea1d7e9bc3409 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| a6f98419e163d44e31a03738871f9f54a79ef78fd79082ea66964ef1de7b8f51 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| b1d48138cb2b3f1e23bf6edf69ba2b515719c087a0e9af8691250646bade7508 | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| be0c0247719e8f5a480acde8641ad3f2eb2535396ac40a7d09cd2075e537c03a | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| c2a135233b54d49bfa1110c2dfd3fa3d2f2b5030d17c173d6e1d6698ebb3b940 | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.