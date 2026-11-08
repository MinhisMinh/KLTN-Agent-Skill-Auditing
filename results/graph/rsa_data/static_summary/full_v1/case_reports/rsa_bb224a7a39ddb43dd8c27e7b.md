# Skill Evidence Report: rsa_bb224a7a39ddb43dd8c27e7b

## Summary

4 operation candidate(s) across 1 file(s); 0 same-file static flow candidate(s). Evidence is not a maliciousness or runtime conclusion.

| total_files | analyzed_files | unsupported_files | parser_errors | ast_entity_count | callsite_count | total_operation_candidates | total_flow_candidates | statically_supported_flows | unresolved_flows |
|---|---|---|---|---|---|---|---|---|---|
| 2 | 1 | 1 | 0 | 6 | 4 | 4 | 0 | 0 | 0 |

## Operation and flow evidence

- Operations: `FILE_WRITE:2;PROCESS_EXEC:2`
- Source→sink: `NONE`
- Highest-operation files: `clipboard-paste.sh:4;SKILL.md:0`
- Files with flows: `NONE`
- Major limitations: `NONE`
- Notable target/reference types: `FILE_PATH`
- Manual review priority: `NO_EMITTED_UNRESOLVED_FLOW`
- Recommended next layer: `MG2A_OR_PARSER_COVERAGE_IMPROVEMENT`

## File reports

- [SKILL.md](../file_reports/rsa_bb224a7a39ddb43dd8c27e7b/SKILL.md__0e95f5a366.md)
- [clipboard-paste.sh](../file_reports/rsa_bb224a7a39ddb43dd8c27e7b/clipboard-paste.sh__cf961befdc.md)

## Boundary

Evidence is same-file static evidence only. Cross-file invocation, runtime behavior, policy violation, and maliciousness are not inferred.