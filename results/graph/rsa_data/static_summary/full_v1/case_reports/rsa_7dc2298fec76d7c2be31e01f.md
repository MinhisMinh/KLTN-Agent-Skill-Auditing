# Skill Evidence Report: rsa_7dc2298fec76d7c2be31e01f

## Summary

1 operation candidate(s) across 1 file(s); 0 same-file static flow candidate(s). Evidence is not a maliciousness or runtime conclusion.

| total_files | analyzed_files | unsupported_files | parser_errors | ast_entity_count | callsite_count | total_operation_candidates | total_flow_candidates | statically_supported_flows | unresolved_flows |
|---|---|---|---|---|---|---|---|---|---|
| 4 | 2 | 2 | 0 | 260 | 120 | 1 | 0 | 0 | 0 |

## Operation and flow evidence

- Operations: `FILE_READ:1`
- Source→sink: `NONE`
- Highest-operation files: `generate_budget.py:1;SKILL.md:0;_meta.json:0`
- Files with flows: `NONE`
- Major limitations: `NONE`
- Notable target/reference types: `FILE_PATH;MODULE;VARIABLE_REFERENCE`
- Manual review priority: `NO_EMITTED_UNRESOLVED_FLOW`
- Recommended next layer: `MG2A_OR_PARSER_COVERAGE_IMPROVEMENT`

## File reports

- [SKILL.md](../file_reports/rsa_7dc2298fec76d7c2be31e01f/SKILL.md__0e95f5a366.md)
- [_meta.json](../file_reports/rsa_7dc2298fec76d7c2be31e01f/meta.json__0b54d9e13c.md)
- [generate_budget.py](../file_reports/rsa_7dc2298fec76d7c2be31e01f/generate_budget.py__e2936b5fcf.md)
- [skill.json](../file_reports/rsa_7dc2298fec76d7c2be31e01f/skill.json__91299b6a33.md)

## Boundary

Evidence is same-file static evidence only. Cross-file invocation, runtime behavior, policy violation, and maliciousness are not inferred.