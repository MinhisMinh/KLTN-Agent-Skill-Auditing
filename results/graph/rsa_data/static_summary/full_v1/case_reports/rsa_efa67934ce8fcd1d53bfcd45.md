# Skill Evidence Report: rsa_efa67934ce8fcd1d53bfcd45

## Summary

101 operation candidate(s) across 1 file(s); 11 same-file static flow candidate(s). Evidence is not a maliciousness or runtime conclusion.

| total_files | analyzed_files | unsupported_files | parser_errors | ast_entity_count | callsite_count | total_operation_candidates | total_flow_candidates | statically_supported_flows | unresolved_flows |
|---|---|---|---|---|---|---|---|---|---|
| 2 | 1 | 1 | 0 | 203 | 149 | 101 | 11 | 1 | 10 |

## Operation and flow evidence

- Operations: `DYNAMIC_EXEC:14;ENV_READ:59;FILE_READ:1;FILE_WRITE:5;NETWORK_RECEIVE:3;NETWORK_SEND:2;PROCESS_EXEC:17`
- Source→sink: `ENV_READ->FILE_WRITE:1;ENV_READ->NETWORK_SEND:7;NETWORK_RECEIVE->FILE_WRITE:3`
- Highest-operation files: `stripe-manager.sh:101;SKILL.md:0`
- Files with flows: `stripe-manager.sh`
- Major limitations: `source_operation_unresolved;sink_operation_unresolved;special_or_positional_parameter_origin;sink_operation_category_approximate;source_operation_category_approximate`
- Notable target/reference types: `FILE_PATH;SHELL_PIPELINE`
- Manual review priority: `YES_UNRESOLVED_FLOW_EVIDENCE`
- Recommended next layer: `MG2A_OR_PARSER_COVERAGE_IMPROVEMENT`

## File reports

- [SKILL.md](../file_reports/rsa_efa67934ce8fcd1d53bfcd45/SKILL.md__0e95f5a366.md)
- [stripe-manager.sh](../file_reports/rsa_efa67934ce8fcd1d53bfcd45/stripe-manager.sh__aabf376cda.md)

## Boundary

Evidence is same-file static evidence only. Cross-file invocation, runtime behavior, policy violation, and maliciousness are not inferred.