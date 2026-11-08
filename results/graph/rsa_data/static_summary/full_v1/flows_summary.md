# RSA Dataflow-Level Summary

**OBSERVED:** 343 MG2B flow candidates and 965 evidence rows; supported=22, unresolved=321.

Flow kinds: `LOCAL_DEF_USE:235;SHELL_REDIRECTION:108`. Flows with unresolved ENV_READ-related endpoints: 250.

| source_sink_pair | flow_count | statically_supported_count | unresolved_count | file_count | skill_count |
|---|---|---|---|---|---|
| ENV_READ->FILE_WRITE | 34 | 0 | 34 | 19 | 19 |
| ENV_READ->NETWORK_SEND | 81 | 0 | 81 | 21 | 21 |
| ENV_READ->PROCESS_EXEC | 135 | 0 | 135 | 41 | 33 |
| FILE_READ->FILE_WRITE | 16 | 15 | 1 | 16 | 16 |
| FILE_READ->NETWORK_SEND | 1 | 0 | 1 | 1 | 1 |
| NETWORK_RECEIVE->DYNAMIC_EXEC | 0 | 0 | 0 | 0 | 0 |
| NETWORK_RECEIVE->FILE_WRITE | 75 | 7 | 68 | 25 | 25 |
| NETWORK_RECEIVE->NETWORK_SEND | 1 | 0 | 1 | 1 | 1 |
| NETWORK_RECEIVE->PROCESS_EXEC | 0 | 0 | 0 | 0 | 0 |

A static dependency is bounded same-file evidence, not runtime execution, successful transfer, policy violation, or malicious intent.
