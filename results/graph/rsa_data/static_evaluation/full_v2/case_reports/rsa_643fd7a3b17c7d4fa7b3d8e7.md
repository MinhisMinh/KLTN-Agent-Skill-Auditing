# Skill Evidence Report: rsa_643fd7a3b17c7d4fa7b3d8e7

## Summary

40 operation candidate(s) across 1 file(s); 16 same-file static flow candidate(s). Evidence is not a maliciousness or runtime conclusion.

| total_files | analyzed_files | unsupported_files | parser_errors | ast_entity_count | callsite_count | total_operation_candidates | total_flow_candidates | statically_supported_flows | unresolved_flows |
|---|---|---|---|---|---|---|---|---|---|
| 4 | 1 | 3 | 0 | 59 | 46 | 40 | 16 | 1 | 15 |

## Operation and flow evidence

- Operations: `DYNAMIC_EXEC:2;ENV_READ:20;FILE_READ:1;FILE_WRITE:6;NETWORK_RECEIVE:2;NETWORK_SEND:2;PROCESS_EXEC:7`
- Source→sink: `ENV_READ->NETWORK_SEND:4;ENV_READ->PROCESS_EXEC:7;FILE_READ->FILE_WRITE:1;NETWORK_RECEIVE->FILE_WRITE:4`
- Highest-operation files: `run.sh:40;README.md:0;SKILL.md:0`
- Files with flows: `run.sh`
- Major limitations: `source_operation_unresolved;sink_operation_unresolved;special_or_positional_parameter_origin;sink_operation_category_approximate;shell_command_output_semantics_unresolved`
- Notable target/reference types: `FILE_PATH;SHELL_PIPELINE`
- Manual review priority: `YES_UNRESOLVED_FLOW_EVIDENCE`
- Recommended next layer: `MG2A_OR_PARSER_COVERAGE_IMPROVEMENT`

## File reports

- [README.md](../file_reports/rsa_643fd7a3b17c7d4fa7b3d8e7/README.md__b335630551.md)
- [SKILL.md](../file_reports/rsa_643fd7a3b17c7d4fa7b3d8e7/SKILL.md__0e95f5a366.md)
- [docs/OPERATIONS.md](../file_reports/rsa_643fd7a3b17c7d4fa7b3d8e7/docs__OPERATIONS.md__3b441db82a.md)
- [run.sh](../file_reports/rsa_643fd7a3b17c7d4fa7b3d8e7/run.sh__d31ce04530.md)

## Boundary

Evidence is same-file static evidence only. Cross-file invocation, runtime behavior, policy violation, and maliciousness are not inferred.