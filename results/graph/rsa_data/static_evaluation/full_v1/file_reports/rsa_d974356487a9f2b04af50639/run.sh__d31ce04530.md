# File Evidence Report: run.sh

- case_id: `rsa_d974356487a9f2b04af50639`
- relative_path: `run.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 23 operation candidate(s) and 6 flow candidate(s). 20 operation(s) remain unresolved. 5 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 37 | 28 | 19 | 4 | 5 | 1 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 00fcbe7b9adc1172558b2d7f8f07fefb34fcdc7ed2fabc0f286a529bdd4cca21 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 20d4426e4cb3097d97776569cf2154b31c9183bfed891ceba9fa79374a44bbd6 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 28dc9832303fc067ccf48159aa1ef8d52b40c1d5e46cf2858abedece21583b9a | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 2b6c13dd8c41c8ab1d2684ffcb3b7d5d9cebb0d98eed303e6b8b7cb42df12a4c | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 309c8818d412d092938634b16c1d4d29f64273130eaf01a44b5441d037077a6d | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 36478e49b72bb65f846c00e2ccdce53e0f7a120330724dcd6f04400f070c6dcc | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 4c1366b94fdfd6725146ea0cccacefd24800e7ae640943a181e99815baf33288 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 582f180204af8864a2841eb129ff18173c2c24ce76e85eabcc796fd1eee57e91 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 1 |
| 6838c8cd794442bb50a61330685ab61b6e0b05590bc525843e6ab69b79b8dfd8 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 736d8d3a0708dfd5b93a71b26f980eed4ba6e59c7d6112c3bfd119db10bfc926 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 80aa98498d67b35b0fb40078aeaecdd6aaed24203393d1fb941a3d8b579d3fc9 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 85e7adf72b7b742dd03a3cf2ec00f91215c466147e226adb89237d48e5b8b478 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 91ece4858da0010a29922e5dbb0518fa7efbce5a167adf9cfa339998a4904db5 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 9bc9b5f60584844f67628b5c8533070567ee9fafff9fbcb55d7bfc4f59453801 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 9fbde6a99da4f3c24a6b4926cc15b29c2961f85a483a5ab347913feba92fbac3 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| aac589fc13e37e1b4173e1a210d54170e7cd8fd31f1f5cc5a229f530f75ce2e3 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| b0270732e701adf2d30aee3d8d0f7befb8500e25b96235e1a981c49fed7e1fc4 | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 1 |
| b3306dee802ab55fbb595eca33d3e347a1db1dfaf78e1dc96fa44771b6d34453 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| b46d5c59008643da589800b73baacfc7f575f2b69b672456a329b6f9fc95c0e3 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| d96be174d65f9ddd8f64263901705585b06c84758c08c53502b54dee1f7ff8a1 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| e2b4bc7a8f886eb31187f3b65351f1e51f9329f5fed1576281ab85ce3100d4a2 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| f18a2d850da1ad88b7b6050b8d64fd48165ee84d88f13300c46efcc9ad8755e4 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| f90adb49f806ea3735db1fa39c02e48f203732548a39f208bcdaa832b5b30aef | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 41c8dea89036b9c1df9d32f1f292faeba07a3817274aedbd8253f5dd08800caf | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 49a08428797476342c4af0fb8c7f6a096bb915ecc45d5e3dffcff0473882cf27 | FILE_READ | FILE_WRITE | STATICALLY_SUPPORTED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_category_approximate"] |
| 7ea489d2f6fb71539e0114c4eb802883fda1553ad249e35a6106d75e9c8ad0a0 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved"] |
| 99efd1cff7c40f66e007ca29b7905d31ac5486a1634a985f48b54b6fd8a7ac4e | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| b38428964e32a4d45cc6b823d063a334deea12b412ffaab5654c717ebfecf085 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| e94baeae60df93d33720f5e7856f7cbcba4ea7de88a0d5b9e6c2792037a71ead | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.