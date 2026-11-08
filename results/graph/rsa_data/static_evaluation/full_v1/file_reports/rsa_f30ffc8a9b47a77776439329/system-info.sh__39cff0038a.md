# File Evidence Report: system-info.sh

- case_id: `rsa_f30ffc8a9b47a77776439329`
- relative_path: `system-info.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_NO_FLOW_FOUND`

## Grounded assessment

MG1 status parsed; 12 operation candidate(s) and 0 flow candidate(s). 9 operation(s) remain unresolved. No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 18 | 13 | 27 | 0 | 4 | 3 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 3034541a44187399936494c6d1fa36d1124c0da2db2c6c3279b45163385ee974 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 372fac687f665441385410050ddf844147f253464d6688a4aae99af1e8d9f1a9 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | HOSTNAME | 0 |
| 402f9d4ea830e004bbde5f8b441c6da5a904cb9f3d273b826272b0213e331931 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 89709f9b3262f33a27ceaf86a6b774480018117cc2454622dd8c3e193d655bdc | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| 98c2c104994ef69786b75b9f9e065dc343055cd69596aaab13c982008c91cdb0 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | DIRECTORY_PATH | 0 |
| 99a48256f5c81203f1a55f5b4bada6237dc5fa8aed1876f3b2e4c6cbffd9b7f7 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 9f1584b79c6bed39c1e6ca21f04fd4c1642cfea245df4ca4290ae3278f7c5de3 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a642325f2799d32569a8ad7adcaeaecdc780fa1f6b1a369291124b4bc88c8b8c | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a7f7844d4a211a7a4046358ce793b2d88be54c69a26154846e459a489915ebfc | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 0 |
| bfb2b5ae9054aa837a459454d1cc57425eb0d3df03e4625929d9de1f9107b3b2 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 0 |
| d887e2c871e42b72322568a33620a2aebea4b54729925136975919bbdd829ce5 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| f1aff008aa637091428d0ca1c4733ea7c6562466546e60de472f359b7d4f4605 | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 0 |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.