# File Evidence Report: system-info.sh

- case_id: `rsa_40729d295825d030ba9e1c25`
- relative_path: `system-info.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `NO_ELIGIBLE_SOURCE_SINK_PAIR`

## Grounded assessment

MG1 status parsed; 14 operation candidate(s) and 0 flow candidate(s). 11 operation(s) remain unresolved. No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 27 | 22 | 19 | 0 | 7 | 1 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 0ec2cd61afcd2e3eca8a5e024d014abf18dc58174ccc00b3f7f0fc50c8bc3717 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 0 |
| 351cc12ea1587568ec173d2e8bd940292f4f7d199e2ac9cb13db73803dab790a | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 56c7f26797401b9b81e25c77a1d82386a3eae743871ac436330f4a088714fbc2 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 6aeaf339716786b47d03614778941abcda15cf9799ad950c6a30926d05281758 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| 6ebc3bc096e0f4aa5ca566aeab3c94a9cf957389e6bb43f9ab23b5dbd76a897e | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7044dc2d9c1be247a36acde361d014891bc0df76fa25bb425f448178ef390324 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7d217bec9ea819bcea3d3356e8c828991637fc257d380093403bc345b70d72e1 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 0 |
| 91ad517107f093dfdd34c17c477bfc2ec8a303511768e5997fad08edaa99a587 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| b42f00c76c6f35a0e4a3692fc557c22b95caf1451dea1d1c4d5f02174889e5f6 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| c7224a1c8a828a1fb52e45fa3339382151cc1384c9bbe7c47b2cb4e06ede9cc6 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| cc5311d68855e7fd712db042b5c38758d3b6572e117c1a4e154d2557f93b488a | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| d185efd8191316eb01f1a59dba7ec00dc0604e3e8b68ec2248405dcab22c4808 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | HOSTNAME | 0 |
| e1609dff50f9bc3d44982a74942739ef1e0be802170b463f80894416b03263da | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| e4d39b4b232b68812b84580275f114a33a8f99744a7bed8cd10214661786d979 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.