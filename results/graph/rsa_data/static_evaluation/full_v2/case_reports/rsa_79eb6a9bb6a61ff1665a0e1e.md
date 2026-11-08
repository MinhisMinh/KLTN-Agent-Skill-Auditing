# Skill Evidence Report: rsa_79eb6a9bb6a61ff1665a0e1e

## Summary

3 operation candidate(s) across 2 file(s); 0 same-file static flow candidate(s). Evidence is not a maliciousness or runtime conclusion.

| total_files | analyzed_files | unsupported_files | parser_errors | ast_entity_count | callsite_count | total_operation_candidates | total_flow_candidates | statically_supported_flows | unresolved_flows |
|---|---|---|---|---|---|---|---|---|---|
| 6 | 4 | 2 | 0 | 506 | 219 | 3 | 0 | 0 | 0 |

## Operation and flow evidence

- Operations: `FILE_READ:1;FILE_WRITE:2`
- Source→sink: `NONE`
- Highest-operation files: `batch_export.py:2;cad_utils.py:1;SKILL.md:0`
- Files with flows: `NONE`
- Major limitations: `NONE`
- Notable target/reference types: `FILE_PATH;MODULE;VARIABLE_REFERENCE`
- Manual review priority: `NO_EMITTED_UNRESOLVED_FLOW`
- Recommended next layer: `MG2A_OR_PARSER_COVERAGE_IMPROVEMENT`

## File reports

- [SKILL.md](../file_reports/rsa_79eb6a9bb6a61ff1665a0e1e/SKILL.md__0e95f5a366.md)
- [_meta.json](../file_reports/rsa_79eb6a9bb6a61ff1665a0e1e/meta.json__0b54d9e13c.md)
- [batch_export.py](../file_reports/rsa_79eb6a9bb6a61ff1665a0e1e/batch_export.py__5da0e594b8.md)
- [batch_modify.py](../file_reports/rsa_79eb6a9bb6a61ff1665a0e1e/batch_modify.py__4e6dff6938.md)
- [cad_utils.py](../file_reports/rsa_79eb6a9bb6a61ff1665a0e1e/cad_utils.py__4d5d6da904.md)
- [generate_dwg.py](../file_reports/rsa_79eb6a9bb6a61ff1665a0e1e/generate_dwg.py__3c1e229af4.md)

## Boundary

Evidence is same-file static evidence only. Cross-file invocation, runtime behavior, policy violation, and maliciousness are not inferred.