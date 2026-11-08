# File Evidence Report: install.sh

- case_id: `rsa_128349fe49ea3385fb865546`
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
| 0bafb501372213538bd85923c8241956c48067cf435ba085dfb8e6277d8bd930 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 15b6bf884a8dfd7a47455ff567534d61cb27623d85e5313874a6ea772ffa97ad | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 1bf5a146d7a263d8fb831cfb5841a42e34c657964debf86013c0023bf24f7614 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 1c3cc0689ac868a764cf2851a2174477fdd71565e62d7bff964a09a2d844346d | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 36ef399145ed450e763f8ce4e3b1830ccc628be928a69385a590ef64cf5aaf28 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 5ebbce3da07db7cd5d17bd1a6a853658350e037930e1f41ba7890fb9a9420964 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 639b08fda62f8614eae7c1cdf0a891b313c0ad6613a6b4159e42a663f4eaa67d | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 67d33b98b095bf9873c7b5d319dea36ffff003240a6ab4643941c62cfe82bc65 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 8518c91cfaa0f3ef979e5430e3d99f59435d10ae467be3ea8d654ea576458a4f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 87a8093bce9ce237324f3f6f606b6fff913d4540b138f1008f7cbbc7feb9c25d | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 1 |
| aeee33fd7dd04f1db3b195b8690c762f2d4d94ef596533ed025a7abe38719321 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| b389e7563c1bce9d26c2d484ceda2955406d3113446066ecbe2aca1f69a8bfe4 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| b55377a91aa4f59e06c1cfdaa3f950a9a764f77181a66a61a634980b2498865c | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| b84506c9a5d4d0d74f66b9303aa5f1ae28bfe6458a78b329faedd8e5ae08ccaa | NETWORK_SEND | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| c5675a0fd587edce1ab6490ebef91f6e82a6ff7e5c50f73faa546555dfd39fb4 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| da99a42cab8c6714ddae1d9f01b8273d24c3783e5b6fb6d51f9e985266e13661 | FILE_WRITE | SHELL_FILE_WRITE_COMMAND | APPROXIMATE_CATEGORY | FILE_PATH | 2 |
| edae676acfdc7879b664946b624638d51ebaa696346265880ecfe87eec6a6e76 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| f16435cbbc5bd157bc852c4b6859f6b4a9f9d88c24fd39f8288697c2cf6ca7a9 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| f2ecfe346b1de620c75ffdfbd1e7db8f280de42f963dbce134bebc347cd8ccf7 | NETWORK_RECEIVE | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 0180b393b8eebf92e38871c92bc32de9379906ee92e19b1d594499f3590e5d23 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 23539bdcaf39f8cd47ac6ce2ebdcc32f8e75079372f0862cb234350825ef14b3 | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| 63d51140172bbd02a32b366f5dd5adb9cd948770b0ed878485743e5d8157167d | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| 8a6ee5bb6f8290308f39386f96e50a431a4e61cf17e86ef45d5f087376a2aba9 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 99180a6b7f0c17db6ab0614452ef02ce28b8ede6be6c27ddcfeb3dd4ad69d8a6 | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| ad16fe3b15d1236e1053e84c48cb7ad819018b5bc2c9b73f43bed9718a653b69 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved"] |
| be11fcfa3345a84a1a4fd050ade6b82348bb63098f17c5be7483f8299638557e | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| e644052a89db3fccc356c83aac3fdf40457339fb4b9e5cfd8a027f15f4593a4b | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.