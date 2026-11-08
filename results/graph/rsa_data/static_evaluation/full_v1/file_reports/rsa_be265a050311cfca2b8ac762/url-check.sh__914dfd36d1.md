# File Evidence Report: url-check.sh

- case_id: `rsa_be265a050311cfca2b8ac762`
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
| 0629b5515271f32f44c8834a4eef6a6d47e46201dc940272089e9a2b376d6d46 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 2c65d46f8a7a803db8059deae94ddd4861ffeceafe783b822391388ff6eb005c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 3033245a0449525a133be94b46e46966ae9d19b4c8efbc9f618f0808a299c248 | NETWORK_RECEIVE | SHELL_CURL_DEFAULT_RECEIVE | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 3a2b54e0431026ec3ba5863598cfabd71215b6b44658ca2c87da031f807b2090 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 442f5cae6628ed4c27bf9dfd75f577dd7125a85a69e4e9b844dbe811db094220 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 47269f99f42bdab0b316850bdd259ae1929362cf96e4ebcd3ec73dc8c38dfe7a | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 5be6ca6499efadbdcb13c439c6ef63724e39412a9678bb023e1d7adfc7208abc | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 793e35a643ff9a7e4607a4929d67e02b12c8e2a3b6fe977d1d48fee6787625c5 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 0 |
| 800d63b3813d469a1197a000c5908a4de4d6942877b2f5f7a8a7da0ec69779dc | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a430e8f8ed8b44163151e43cd9cb4aa0ce85b0ce2553a2419bc68b338058f075 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| d1756428c95c1e9289cff18991d07218790194dbd370a7ad7dfdbc30d2ae58ec | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 3f5f0f49911b9055a08314c8ac3adfe3d6a2752d50d50436a305248bb54457df | NETWORK_RECEIVE | FILE_WRITE | STATICALLY_SUPPORTED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_category_approximate"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.