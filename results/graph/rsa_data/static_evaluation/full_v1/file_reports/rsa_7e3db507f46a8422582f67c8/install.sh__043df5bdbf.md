# File Evidence Report: install.sh

- case_id: `rsa_7e3db507f46a8422582f67c8`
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
| 08593718b16f829462789691e230a684ae02887db7b36ad134eff5fbb3adbd5b | FILE_WRITE | SHELL_FILE_WRITE_COMMAND | APPROXIMATE_CATEGORY | FILE_PATH | 2 |
| 0e562c37c4c7b9fe030e6202fadb1edf06cb3cf8d20148bf064b286a4d39313b | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 17258eda3b98776fb9f9e2999b78959fa2f1f7af959e39bb2827ff1bf2f4a597 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| 2939b7c44f25ecbcc884c137ece01c865cdf3952cd6026d4caf063c2eb5c430d | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 2a08e6c57f0792fae3787f80754f7e01c89baa8ee8add1ed92074bdaed25e9d1 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 2e641e9c5791e509c7e7603a5ed302924ac79d98053a15d4c7712117fb0048f3 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 3b008fda945edf816b830644eec9549471d1f54f4725ed4181fd45b76b9976bf | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 45b5e8b3b3c258c5cc79b45d0381773729f8c080038c924e313971c72d89f3d4 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 61e7123659c75001f6aa92fa3ed3775b704387a86d193fe18ebdb2f64ca338f8 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 804bca2e81ba9769e51fb9eb3b0eca48bb0c7f63b6e1b5c7c303b66a38f7d13b | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 927609bcfcaf058e831eb74f9702dbba6d81bddead7a443f4ad74c3a6a50bb1c | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| c73b6b45fd4b15e2823495a473d443a9d11f8e80b091aa3b6fa1757dfbc3c446 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| d31925604774681cb150bb0bdd32406eec3f18045c3f7045c63964339dde72de | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e0c899bb2fb4e013b60faac7c40e3076ba0caf91a6b0e99f80cff769dbeb4f04 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 1 |
| e101007b5f0770b9b5e9de87d0f6276cc8f8a551fcc725e52b9103b2c0d4dd4c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| fc4bc15999560cebf649267aa9d1756a4544857c9ba8a5569a6ffeb57519ec9b | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 12d6422f8903f3f67d9c1d9770e21a5a83fdde7887437180c90e8f8e376f8a95 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 71d653cbf904d595c060cca9ff25e628e3fbd68b056d46fc426c210b7ea4a196 | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| d56602ce02451552bceee9dda4cb4184844118ba09716ecde7856e10cf95353d | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved"] |
| d8ff663e2ab678aee42c98ce375bbd957fab012eff3d1853f66f222c1bfb9358 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved"] |
| fe52ed166d56d82e8e963574e2603459327018b29a8ca8f1310524f052e3f12f | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.