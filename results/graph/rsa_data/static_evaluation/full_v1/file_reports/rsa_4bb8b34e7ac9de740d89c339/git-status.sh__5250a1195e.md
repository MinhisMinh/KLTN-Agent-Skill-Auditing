# File Evidence Report: git-status.sh

- case_id: `rsa_4bb8b34e7ac9de740d89c339`
- relative_path: `git-status.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 17 operation candidate(s) and 8 flow candidate(s). 14 operation(s) remain unresolved. 8 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 26 | 18 | 42 | 2 | 4 | 3 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 1e7d4415aba625e488e8f84b6fbe37faa554b6e1979da53e49160bcbdf46b895 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 27e6413bbac27715eefd1e65e9507919f2438833138c70bf9393ec552ab3f2ed | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 2 |
| 31f461d5f849eec72def3c3c6844b54e83157e7f0d2aa1c7c1ea163d4e0b4dbe | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 357a895324b9e15f4bd848a6f9f65c3f9afff9b1e25a9bde891f370f71ae47b8 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 2 |
| 500be13f7cfdaa45c8ce65b8817ee2f6ef7e106688d8155ae8520c1b9d98f195 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 5087c413e16ce70a2cf03f38e12a0ac6e44b264fe02fc1e810dc0a69f6c0d026 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 602bae9ed4a8c75441e85ecb8063d8cd8e283b5e1dc5d60e05372917286461c8 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 62a4a6bcd2100a523abb354186f22fe8705b66cb89f37c9798708d8857a22331 | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 0 |
| 63226b2c3f26842e97d5edb311dd5d74f27b090894222fba12ee8ef2ce8c1c4e | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 3 |
| 69b5b9ca381d85ff3de7ef1800f58b85dd8a69a37652850a698ba2624d177fb0 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 71d197c0d87151bba7f79194ed3ad7cc33d07a07bd27e1eaff4b167697ccaac6 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 3 |
| 7a042c310aa296a156ebed9a620b75cacb40fa12701d236eaf63142ace2e7d2e | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 0 |
| 8e71310b0af5e13b38238cd32ac6df4f8ea48805f9cde863f13cb6ceb4075c7c | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| a01dadcbeeeb9c355b7c2e7e55fdf382677f1877983a1c081aaf2de7d4527613 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a2fe1dba3f08c15ed2cd611d388517eb23b7d502789dc1fba18f636007ffaa02 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| ebab6049186461238800903b6a0c038c900de1f2409e8e33a29ee04e77b238d3 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| fc9c92a6ec934bb98a4456b806dfd8b53f47a4817ddd75ecba998e704664ace0 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 0bd0fdd9143a242df2db7d335cee1e5ecd5f6276e1dc3fe4885ba7e36c13ebf8 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved"] |
| 2530b8126c4ee95ca0992e4f097b61f9c5a78a74cbb4405da7e75eef77c9450d | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved"] |
| 4e41fb4f63f9185eb9574e6e75102b1dc7570105808ffb8ded1d7cf5a8704cf0 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved"] |
| 70669e19193499e30b5b04e8c26ebc45fd9d879aa06e67b67336dcc930600452 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved"] |
| 87fdbec7f28df8e1ef6ec09b73aed8194079cde56cdaf15966fd5dd484a3e546 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved"] |
| 9ff7b5d9fde8b3769f2f57e7a015fc20f02b407628963f2c79a1606683ae4b67 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved"] |
| af045d54ae3a6c71e8aea83ff439bd6589521acc41c2ff815817410d671182bb | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved"] |
| b36a460a939cbe67a2405be9c4f6eea7be4ee9f65f620d73a550eebb644985f8 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.