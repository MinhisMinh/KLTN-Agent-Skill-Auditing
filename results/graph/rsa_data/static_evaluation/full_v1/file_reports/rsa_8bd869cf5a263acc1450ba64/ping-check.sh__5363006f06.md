# File Evidence Report: ping-check.sh

- case_id: `rsa_8bd869cf5a263acc1450ba64`
- relative_path: `ping-check.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 7 operation candidate(s) and 2 flow candidate(s). 5 operation(s) remain unresolved. 2 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 13 | 9 | 7 | 1 | 1 | 1 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 0d7f646aa74719da41d7cd96b3ddcc3836ae76bb6b4b69e271b229e5136d61b9 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 613ce389311c6289b4c712511b949a71623d6edba441875114f17ff7a0754ad9 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 75d29d45412d71544349b04f61c0f733e63c376b3b8705e474c8230819731111 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 8b3efcaf98e58818b25a4d3dcef37ca8915394ead348458e7d4dcc6a4e938f9b | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| 910fb4f11a3d9ddd1f13c9de74d60c6374d735c3acfeecb7f84235b81f5436d2 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| a90e27f8a9124655c9feb1e08f85835a4c5e091ce855ff962240c7db680b3277 | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 0 |
| d7dc76b7dd3a902a65430535d61995e8a0ae29bc13ed2fd334af9465431ac8da | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 687a1b9dde10228a92a5575b77f7e844e5de17de0351d104f91f679067e7380d | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 4 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| ca0f225a485d1b68b8f97e78e5eb738635e4376c3a993f588479683d1f142fb7 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.