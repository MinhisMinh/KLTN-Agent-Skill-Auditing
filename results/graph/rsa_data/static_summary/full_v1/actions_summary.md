# RSA Action-Level Summary

**OBSERVED:** 1,285 MG2A operation candidates: 50 statically resolved, 191 approximate and 1,044 unresolved.

| operation_type | total_candidates | unique_file_count | unique_skill_count | unresolved_percentage | operations_not_in_emitted_flow |
|---|---|---|---|---|---|
| ENV_READ | 639 | 52 | 43 | 98.435055 | 470 |
| FILE_READ | 48 | 43 | 43 | 0.0 | 31 |
| FILE_WRITE | 164 | 63 | 53 | 0.0 | 51 |
| PROCESS_EXEC | 234 | 54 | 46 | 97.008547 | 101 |
| NETWORK_SEND | 38 | 23 | 23 | 100.0 | 0 |
| NETWORK_RECEIVE | 50 | 28 | 28 | 76.0 | 4 |
| DYNAMIC_EXEC | 112 | 41 | 33 | 100.0 | 112 |

Each row in `actions_all.csv` preserves operation identity, AST/callsite provenance, source span, statuses, uncertainty, linked flow IDs and safe structural-fact IDs/evidence references. Raw fact values are excluded.

An operation candidate is not a runtime observation. Shell variable expansion is not confirmed environment or credential access; NETWORK_SEND is not confirmed exfiltration.
