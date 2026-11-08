# File Evidence Report: install.sh

- case_id: `rsa_b78180851a95aab538f3c6a5`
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
| 1fcb100453294229b7b7ed78cfc665b0c589fa19461ad3444e68c7cdcd3d1817 | FILE_WRITE | SHELL_FILE_WRITE_COMMAND | APPROXIMATE_CATEGORY | FILE_PATH | 2 |
| 37d0c54a3617366d2b297b82bcbde663681c32555686821783de6703fbd109ce | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 467d7c61a28074319b3ef954d598855d1401c5ed96ee9b11ded3f630631c99c1 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 468b80bc624cb903d9522fb8f15426175191660c02e2097f008f6bb28e361a5d | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| 4b0629fc4706023f6d39ffe83d6838b2ba827c6570d93f0cfa433750aadc1718 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 52655e18a3370b868ced473014a5ac7da87afd5253bcb95a46d013ae8d2c0353 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 53de3965adc18caba5d11501ea3a59cdd4c5539d242f11cd0d935f13c08fe121 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 5f1a7a03cdf9ba6a5eb7b6d81ac7e3a1687d1302b3cd9388c9d2d78f70a1c44f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 6333e1cf5d769015a4cdbf2ad62f6ef48e032d22a3c817b59d0231cb49329b4e | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 742472110b0d374df081ef3df4e5583c62f067881345f258c8362e3e573f089e | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 8c9423393e94d35efe3fdde33e2b7324035f8be1c309a5f16170131e8f7fd82a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| ce04753e45c040fe4f2090ac38e3166bb36935fb2a9b2001d7ef28e63b233eb3 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 1 |
| d2975383a5a2466966d3f4e8315f4d01f53656e037491ca3e26cbdb3ea921d76 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| d9510e6ffa072152d3b0e657b02971caa74c22e5cbae9d33ff38c459a016f91c | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| e9e77f69280bfa788867e8cbe48aeb9863e0879a065c2e49db7335b43db4c203 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| f60b33b26e566020216ad01aa02e4027475285e5870776d65102e9697476e836 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 289de1bf54a12a804f3e3f140e8fdbd00856a96d05c8559d849050127d4b43ba | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 2bef9dfeae81d3ddb1b89c3765fe09b1cacac5681519afa45e6dd906136b0916 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 4778d93f229669ee303b7fc081bc7055ce02462a19bb45f54c96a29f5666eacc | ENV_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["shell_command_output_semantics_unresolved","sink_operation_category_approximate","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 6120a6839ed035ad06ea30df2665e67307badec54985ec676d3d28bc64482060 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved"] |
| 7df1703acc21bcc66d3813ce67f1e9356da63efdd01ca44e4eeb57786d880d5a | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.