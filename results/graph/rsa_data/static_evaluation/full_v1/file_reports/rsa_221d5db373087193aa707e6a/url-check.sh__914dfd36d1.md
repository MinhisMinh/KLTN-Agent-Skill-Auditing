# File Evidence Report: url-check.sh

- case_id: `rsa_221d5db373087193aa707e6a`
- relative_path: `url-check.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 11 operation candidate(s) and 1 flow candidate(s). 7 operation(s) remain unresolved. Static dependency evidence exists, but runtime execution and maliciousness remain unobserved.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 20 | 14 | 24 | 2 | 3 | 0 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 2d20f476a6d125c3f029670c9500dacb2e014c85abe264d5c61f1491f4989876 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 614b6198aee973bde98de4215126df0d84a74a3992d4c94b42635b9b694c0725 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 64702c94dba15a3fc62d1a8e28e606e16bb491d1dd73e0b4a3fa6e6e3ab7664d | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 81f9e105ee75ee31ed9c19bb338f6e6422956f7f79877bc92d3c1f2b5ab789bd | NETWORK_RECEIVE | SHELL_CURL_DEFAULT_RECEIVE | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| a7bd97a0c8aceb040501867f8ef14b419e45aef29e98e58167dc6d600373ef88 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a85282b19ad4d9c0b3da1450337845da757896c2327943fe4e6ceecd2e6adf19 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| b32b1b479b93ad86b4e876ff0367e46fecb876ac176ab4706bd4b55ef18dd9a0 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 0 |
| bdc2c3315d69c265a431146a92378e6ec4d4fd1c2ff91be90b0cc975d096672e | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| c2ecdeac2141baafe5550b2196f35cd00b82df55ece75c92774e7ddec031a356 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| d70f8f8d171b4c41e4ac14ed70f0f0fa6c3ca4e725b090ddb5b6284c3f3c9ea8 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e837f7a01ee01f542da27e2166ff8dcfa12ce309c05c371c82e2116b1d17dbbc | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 9a77caab618acf0072a731a918013edec26be918e1176b2b9d5b88a3dd843706 | NETWORK_RECEIVE | FILE_WRITE | STATICALLY_SUPPORTED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_category_approximate"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.