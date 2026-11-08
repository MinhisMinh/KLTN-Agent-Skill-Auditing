# File Evidence Report: url-check.sh

- case_id: `rsa_b328753aafe7a0395c490037`
- relative_path: `url-check.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 20 operation candidate(s) and 4 flow candidate(s). 15 operation(s) remain unresolved. 3 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 31 | 22 | 23 | 4 | 5 | 0 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 1211cce02443a40e5697f27351aaaa38843b9321f370c5f906de69ccd4febf2f | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 189c0f0ffe0fbf5030469f8445732ee8c25ec31cf7df3501f9e99c50efc23fdd | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 22ff52293064775704ebbf0b86c9378511d15a702b2ee91b84f5ed714ccda984 | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 1 |
| 2fa0139e9b88cd20eca65e4ed472cabcc21cc51f0ae482c4756866fa8a371897 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 3cbb9b21b75d9abafb7cff3ce48728c1d32d09869b4311357659abebaed4ba64 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 43513e51aa05bc477b62c0719f14aa4f4ccb98c3af4ed60a33f9221f1b89e30a | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 4ef4ca04fd09d32f2bdb81f38c1e2e5272cf985f9be098633423ed26a1e9ace7 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 5f8c95a68721dd56d99ea59d5c9addab3589fdca9ab9d52532916331347e662e | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 60cd1228ddb06fdb9a9f71bcdc0c014e824945d81a56dc3bfa2409e2a0101215 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 6857ef757d6d30749f702e2dbc8e6d04a6afa4fb9c2dcbda7f0fdd95eb28b456 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7322f26784810fefba39e7cc69266a0edf139e349a3fd580e1f1c08c05b3e7a2 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 7a165f9d1e7370012cf0fd65d47257ff325b5d04491daca973f43ff1d11fb659 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7c15ebc9b501dfa5d730225ed239c08ee27bfed1584b3827683094b88204f04e | NETWORK_SEND | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 1 |
| 7eda99775d4e66b60bc5802efc574f864b69e6d7c4fb15b5a2c65d8e58725063 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 91b916945d55ee5dcdc6a3fa784d1c04833f7dc36852940eaf4bedf72baab8fc | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a43a8db9d735f4dc751e1704a853f7e412871e6e2368567ea538232c4e052aca | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| bc0cf167dd90bedbcd0bc7cdee8eecf58c91a60608c35954601d97ad0b4fbd1b | NETWORK_RECEIVE | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| e007023cd80c5fd79cf5374c1108abb04b9335fb5f78d52f50e5da35cff9ae21 | NETWORK_RECEIVE | SHELL_CURL_DEFAULT_RECEIVE | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| ee501fcee19b9ff0ca15471061c5e1a105deb0a71c9c3c5b83ebdc7489806782 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 1 |
| fdc40c9465d14e955bebb23683c80fb56b8ca0fefa027d243c8c48f2ade40c9c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 4b47c9d2861bda43538b83923e2bef3005989c5013ca735c34b13438c0829cec | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| 538971dea814819616fc14a628243a1f7c31b37e546a0aba5acddb59aa05dde8 | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| d353a15fd334605075a21de55f10618669a1908b50c2b1ce239d27485ecbec95 | FILE_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_category_approximate"] |
| e7d2cbe19e044a86fe06c53526230c76a1381e7818313caff7b73d729f010594 | NETWORK_RECEIVE | FILE_WRITE | STATICALLY_SUPPORTED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_category_approximate"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.