# Skill Evidence Report: rsa_6baaca456a105af3fb96df15

## Summary

8 operation candidate(s) across 1 file(s); 1 same-file static flow candidate(s). Evidence is not a maliciousness or runtime conclusion.

| total_files | analyzed_files | unsupported_files | parser_errors | ast_entity_count | callsite_count | total_operation_candidates | total_flow_candidates | statically_supported_flows | unresolved_flows |
|---|---|---|---|---|---|---|---|---|---|
| 3 | 1 | 2 | 0 | 285 | 85 | 8 | 1 | 0 | 1 |

## Operation and flow evidence

- Operations: `FILE_READ:2;FILE_WRITE:2;PROCESS_EXEC:4`
- Source→sink: `FILE_READ->FILE_WRITE:1`
- Highest-operation files: `_scripts/archive.mjs:8;SKILL.md:0;_meta.json:0`
- Files with flows: `_scripts/archive.mjs`
- Major limitations: `exception_path;unknown_function_return`
- Notable target/reference types: `CONFIG;CONFIG_FILE;FILE_PATH;MODULE;VARIABLE_REFERENCE`
- Manual review priority: `YES_UNRESOLVED_FLOW_EVIDENCE`
- Recommended next layer: `MG2A_OR_PARSER_COVERAGE_IMPROVEMENT`

## File reports

- [SKILL.md](../file_reports/rsa_6baaca456a105af3fb96df15/SKILL.md__0e95f5a366.md)
- [_meta.json](../file_reports/rsa_6baaca456a105af3fb96df15/meta.json__0b54d9e13c.md)
- [_scripts/archive.mjs](../file_reports/rsa_6baaca456a105af3fb96df15/scripts__archive.mjs__72ba14d837.md)

## Boundary

Evidence is same-file static evidence only. Cross-file invocation, runtime behavior, policy violation, and maliciousness are not inferred.