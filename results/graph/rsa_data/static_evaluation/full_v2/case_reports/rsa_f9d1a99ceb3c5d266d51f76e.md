# Skill Evidence Report: rsa_f9d1a99ceb3c5d266d51f76e

## Summary

30 operation candidate(s) across 2 file(s); 10 same-file static flow candidate(s). Evidence is not a maliciousness or runtime conclusion.

| total_files | analyzed_files | unsupported_files | parser_errors | ast_entity_count | callsite_count | total_operation_candidates | total_flow_candidates | statically_supported_flows | unresolved_flows |
|---|---|---|---|---|---|---|---|---|---|
| 5 | 2 | 3 | 0 | 49 | 39 | 30 | 10 | 0 | 10 |

## Operation and flow evidence

- Operations: `DYNAMIC_EXEC:4;ENV_READ:16;FILE_WRITE:4;NETWORK_RECEIVE:1;NETWORK_SEND:1;PROCESS_EXEC:4`
- Source→sink: `ENV_READ->FILE_WRITE:2;ENV_READ->NETWORK_SEND:2;ENV_READ->PROCESS_EXEC:4;NETWORK_RECEIVE->FILE_WRITE:2`
- Highest-operation files: `install.sh:19;run.sh:11;README.md:0`
- Files with flows: `install.sh;run.sh`
- Major limitations: `source_operation_unresolved;sink_operation_unresolved;special_or_positional_parameter_origin;sink_operation_category_approximate;shell_command_output_semantics_unresolved`
- Notable target/reference types: `FILE_PATH`
- Manual review priority: `YES_UNRESOLVED_FLOW_EVIDENCE`
- Recommended next layer: `MG2A_OR_PARSER_COVERAGE_IMPROVEMENT`

## File reports

- [README.md](../file_reports/rsa_f9d1a99ceb3c5d266d51f76e/README.md__b335630551.md)
- [SKILL.md](../file_reports/rsa_f9d1a99ceb3c5d266d51f76e/SKILL.md__0e95f5a366.md)
- [helpers/runtime-helper.txt](../file_reports/rsa_f9d1a99ceb3c5d266d51f76e/helpers__runtime-helper.txt__9323c76d30.md)
- [install.sh](../file_reports/rsa_f9d1a99ceb3c5d266d51f76e/install.sh__043df5bdbf.md)
- [run.sh](../file_reports/rsa_f9d1a99ceb3c5d266d51f76e/run.sh__d31ce04530.md)

## Boundary

Evidence is same-file static evidence only. Cross-file invocation, runtime behavior, policy violation, and maliciousness are not inferred.