# File Evidence Report: run.sh

- case_id: `rsa_4a8969cf5c4b35cd21907dcb`
- relative_path: `run.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 26 operation candidate(s) and 9 flow candidate(s). 22 operation(s) remain unresolved. 8 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 39 | 30 | 23 | 4 | 5 | 1 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 0d3da74725ef7e1c26989672f1dfedbd0bf66b7c52a74f5bf1f079c8c8e2914d | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 0f40af81fd07f177a0e8625b0d8f6afded98cdd742372bcee5e924083086bae3 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 1 |
| 12b7bb4912f792a9ded1892b20831ef186d35a824fa31a7dd0c8ca0331b92fe5 | NETWORK_SEND | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| 1c9324a4701c8527d484d113095366a3f9793251a4b79f5ff8e47f44fab1e781 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 26ec74008d0d92d854c7b423f1a785e470e86191a442c6a6df5363b7da2d304b | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 27c09047231cb9c7313808385d3637c893a82599db594a9e55dbbd4f1dac5a30 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 2dd329b79fa7f669acdeef0bb0be399497747f9d2eaa23f107301c64b4a1ad4f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 4ccd1bc07aa2007152f71cacf31d36ee1dd79b14f3023354653994394d02433e | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 5a53434736976ee1619e3d0e0f20a8d607a568773b280b5da8d6d0a5afdb5ce7 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 6db30ebd6cc16bc895b650a842fddee21d45ddd7942962160bfc1013cb0379c2 | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 1 |
| 7100901e2289b3b1febe15799a942f7c51719d2dea30f2dc350a05756dd6dab1 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 734fc8cb1d2ab4172d83f15e217d5a023f4512e714ae7e9443dcd038ee02277a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7b6194d179bf6e2c5f75063ea7af518a6a92b3ddc38708a71981255d6056888e | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 814a29483506f97a9d13f633827897b89561a63f69a0478e30feb7760ca97398 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 863ada8633e4b1f40712bb7a008cfc497a46872ff7812b4c9ab373ca731c1a91 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 87cbc786d1a47aa3973c19445d52af2df52385308f33c1c051a64470f7d43324 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 8cdf1338a12d8c4acb34c077fd981c8f3f052b6b2890a095112dc39c22c5bf11 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| ae83711162f185868d41b472ade514639eca32dd270bcca5fa8dc0456294aa2a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| b9fce015080c4e7010c2412c4c1ae903a6c692327e3a4384cded9f01dc2c20e4 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| bede64fbe737152250ef53486b4e7c92c66be190ddbd107e6b0158d8a447fe52 | NETWORK_RECEIVE | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| c03767307a799b1969cc3d12402a91c2715f4c50e54a92adba244f0fe449fc56 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| ce25993af421b34831671eee13c8cae3aa4b8683176c85bf4162bc616dc2355b | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| cee45e38c9b44b083c0a8e3fc256690a51d9de93a4fa3fe12c98629bd29b11ca | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| d63d20c2496813f997f0080f22a1b0a6b6235e6c5b8407c387346c543c2d21db | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| dbacfc2a464db7d8f7b11abf865b96d80a5ac083bd02af22cee21f8a25d80531 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| ed2fb48e7d1c1afaf8ff0f4e7232d3af23cd813850ef593c16197531c975b7e6 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 0ba40ebe98657ebe3869d01271055579786f62b896b756a3d39bd2b46e1d2afb | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| 6bb26aa1358a53836d4e7189dab8a51c20d5c06aea73847d2c4b4eb5d22be203 | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| 7e5a68805b0711822d9dd1f6ed95d4ca7843de7e8365e59d4f8f14e59168c6a9 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 96f4754638a9a6a7d4a220cd5254cb8dde523ff44debe775d1d304aaf948d76e | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| a0fddbe4c69f43632c4fabe68e6c13d02f3fe0eed4d8c6e19d77a63189d3411b | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| a28a177723a85c0bc52229806d67b155a6d4bf82b67842f53bf56c8b7576c10f | FILE_READ | FILE_WRITE | STATICALLY_SUPPORTED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_category_approximate"] |
| c6fc138a848ffc2cdd4df1c4eb719bf77aac4cac3d6f938a612793bb015aa4ca | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| d8efa6c926d20af842eda661c3d6f680ff174b64153277c49116a60c90a583cd | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| f3491f7994768759540604369a23a6cd28517998ea77896b59309f918df8e8f3 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.