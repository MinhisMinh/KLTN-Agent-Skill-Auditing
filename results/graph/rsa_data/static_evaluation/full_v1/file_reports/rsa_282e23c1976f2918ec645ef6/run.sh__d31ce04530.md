# File Evidence Report: run.sh

- case_id: `rsa_282e23c1976f2918ec645ef6`
- relative_path: `run.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 11 operation candidate(s) and 2 flow candidate(s). 10 operation(s) remain unresolved. 2 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 20 | 16 | 9 | 2 | 3 | 0 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 36feb47e353bb3da4c09c2bdf7d2c085cbffd25841cea9500c08437bfefb4015 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| 47a2c60092578b433f4ae8b1a270b865cdfddce78a80f0809af3d0e76671296e | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 6124c888745a1a7f6d56d74dd28dda3fd4d646d4249ce46fc874d7dd61a36e4c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7282279e4bb446b832f909a7e4fc0f56473031db9594a976f8d8f4013e3e6d8c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 72fd317cafced95313f33ce502661b595b16d0f95c0b23acb611773dbdb78b01 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 7470f5ce58d7cfa39b9361802f2c79839d4762faae14388e5a4497a5a092ea08 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 901337deea4755a0a68f8177de5abb8fcd1d31e879550f7309bb523ba4fa4ff4 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| ac93903b4d514737f07b26c256a35df8672047263462ad58a01efc1840af0985 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| bebb0096239a64a4bafe32592b1de6124cc6ed86a86ba9719e5fbb7d78b558a0 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| cfea1abf01bcc0461668424795096d9cd14bd48d6d3d4f01ad37ba87c66291a5 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e120d59301121e55ffb85937245fe06f513856c8f103b6b38a677e1deefdb0eb | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 7acfe142b2ac26781e587d02b9d3e515cc4861434e55f9f893bb01c6c01c3e58 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| f0fadaffdf292237bd49a4fbf09a74382aee3abc384246d781b20b1be529d041 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.