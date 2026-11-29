# MG2B Multilingual Conservative Dataflow v2 — Scientific Quality Report

**Status:** OBSERVED from this reproducible static run; candidates are not confirmed behavior or maliciousness.

## Coverage

- Flow candidates: 26,368.
- Statically supported: 1,297.
- Possible but unresolved: 25,071.
- File-level coverage rows: 4,918.
- javascript: 56 flow candidates.
- shell: 26,312 flow candidates.

## Interpretation boundary

No emitted flow proves runtime execution, successful transfer, authorization conflict, or malicious intent. A missing flow means only that this bounded analysis found no supported relationship.

## Known limitations

- `shell` / `source_operation_unresolved`: 24,659 observations.
- `shell` / `sink_operation_unresolved`: 14,413 observations.
- `shell` / `shell_command_output_semantics_unresolved`: 12,106 observations.
- `shell` / `sink_operation_category_approximate`: 11,899 observations.
- `shell` / `special_or_positional_parameter_origin`: 9,555 observations.
- `javascript` / `unsupported_construct`: 4,184 observations.
- `shell` / `branch_merge`: 1,932 observations.
- `shell` / `source_operation_category_approximate`: 1,881 observations.
- `shell` / `unsupported_shell_expansion:concatenation`: 1,001 observations.
- `shell` / `dynamic_execution_runtime_semantics`: 495 observations.
- `typescript` / `unsupported_construct`: 309 observations.
- `javascript` / `unknown_function_return`: 47 observations.
- `javascript` / `branch_merge`: 18 observations.
- `javascript` / `container_or_property_propagation`: 12 observations.
- `javascript` / `object_or_property_mutation`: 10 observations.
- `javascript` / `function_argument_origin_unresolved`: 9 observations.
- `javascript` / `exception_path`: 7 observations.
- `javascript` / `closure_interprocedural_unsupported`: 3 observations.
- `shell` / `unsupported_shell_expansion:arithmetic_expansion`: 1 observations.
- `shell` / `unsupported_construct`: 0 observations.

The implementation is intraprocedural and per-file. It does not claim general interprocedural, cross-file, implicit-flow, complete alias, complete shell-expansion, callback/promise, or whole-program points-to support.
