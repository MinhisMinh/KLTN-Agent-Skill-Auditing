# MG2B Multilingual Conservative Dataflow v2 — Scientific Quality Report

**Status:** OBSERVED from this reproducible static run; candidates are not confirmed behavior or maliciousness.

## Coverage

- Flow candidates: 3.
- Statically supported: 0.
- Possible but unresolved: 3.
- File-level coverage rows: 3.
- shell: 3 flow candidates.

## Interpretation boundary

No emitted flow proves runtime execution, successful transfer, authorization conflict, or malicious intent. A missing flow means only that this bounded analysis found no supported relationship.

## Known limitations

- `typescript` / `unsupported_construct`: 22 observations.
- `javascript` / `unsupported_construct`: 3 observations.
- `shell` / `sink_operation_unresolved`: 3 observations.
- `shell` / `source_operation_unresolved`: 3 observations.
- `shell` / `unsupported_construct`: 0 observations.

The implementation is intraprocedural and per-file. It does not claim general interprocedural, cross-file, implicit-flow, complete alias, complete shell-expansion, callback/promise, or whole-program points-to support.
