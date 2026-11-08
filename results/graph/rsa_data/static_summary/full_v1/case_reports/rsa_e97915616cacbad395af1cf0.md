# Skill Evidence Report: rsa_e97915616cacbad395af1cf0

## Summary

3 operation candidate(s) across 1 file(s); 0 same-file static flow candidate(s). Evidence is not a maliciousness or runtime conclusion.

| total_files | analyzed_files | unsupported_files | parser_errors | ast_entity_count | callsite_count | total_operation_candidates | total_flow_candidates | statically_supported_flows | unresolved_flows |
|---|---|---|---|---|---|---|---|---|---|
| 2 | 1 | 1 | 0 | 42 | 27 | 3 | 0 | 0 | 0 |

## Operation and flow evidence

- Operations: `FILE_READ:1;NETWORK_RECEIVE:2`
- Source→sink: `NONE`
- Highest-operation files: `ip-info.py:3;SKILL.md:0`
- Files with flows: `NONE`
- Major limitations: `NONE`
- Notable target/reference types: `CONFIG;CONFIG_FILE;FILE_PATH;HOSTNAME;MODULE;PORT;URL;VARIABLE_REFERENCE`
- Manual review priority: `NO_EMITTED_UNRESOLVED_FLOW`
- Recommended next layer: `MG2A_OR_PARSER_COVERAGE_IMPROVEMENT`

## File reports

- [SKILL.md](../file_reports/rsa_e97915616cacbad395af1cf0/SKILL.md__0e95f5a366.md)
- [ip-info.py](../file_reports/rsa_e97915616cacbad395af1cf0/ip-info.py__a81f0f8f34.md)

## Boundary

Evidence is same-file static evidence only. Cross-file invocation, runtime behavior, policy violation, and maliciousness are not inferred.