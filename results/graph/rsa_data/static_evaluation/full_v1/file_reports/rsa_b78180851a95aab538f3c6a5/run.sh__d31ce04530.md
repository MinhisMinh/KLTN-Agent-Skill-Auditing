# File Evidence Report: run.sh

- case_id: `rsa_b78180851a95aab538f3c6a5`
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
| 07dc3906d00014ecbab7374d17479c863c2a0f09179599566f55409c87e12c4a | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 37f2e982351fba76906db26e026ba1238286d6e0e89d7ac264b7aa7d9e2bead9 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 56d23a7ac3cee1f90ca5682a9142b00122524b53a2bd0e8b8d197a285c4212f0 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 5f77a1aa8b2348b1a7c196c68437e2725c20943f92aa041ff1c3920f74d1a630 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 77a8367b1273b440266597dd6a8d39b66e23ae1a1f42cd0e1640110503191ff1 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7896d308ba13e0806ef36d601402bc8e38f906dfc848584dbb36ae56e3069600 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 955c33ce70021046207eb173b7f8902ac17f31b02fdcb7c180ad25a49efb9050 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| c1e00fe0f8f80729c6b923feccf138900d55768de88a344ad3e269aeb549e68d | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| d1289e52395cf43322621ec22d1622b73f148f95c330de874a1bae8647416e7a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e2714e072194b94596860334c015ec885db3a615a9020fbba592058ca47fe3b0 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| e775a94e649458ab0f03301672f486c952507dfd9179f287a2faf0634bff04d9 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 5ecf9b902db44e9416670c88e172aff684a3a61396041f5c57d717489722ded9 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| fafe4b625826c4d8b04fdb5a8c83f7975a79e4ff562e6f16ea90d2ddc1974700 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.