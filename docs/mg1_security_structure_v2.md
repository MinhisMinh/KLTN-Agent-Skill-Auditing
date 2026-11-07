# MG1 Security Structure v2

**Date:** 2026-11-05  
**Status:** IMPLEMENTED, regression-tested, and OBSERVED valid on RSA Full. The methodological decision remains Proposed.

## Compatibility

`mg1_security_structure_v2` replaces no historical artifact. Existing v1 directories, Parquet files, IDs, and validation records remain unchanged. The validator dispatches v1/v2 argument schemas from the manifest. V2 adds `syntactic_occurrence` to argument facts and uses tool version `0.2.0`.

## Identity correction

V1 extension AST/callsite IDs used native kind plus source start position. Nested JavaScript method-chain calls can share the same start position and have unresolved callee symbols while ending at different columns. Their callsite and AST IDs therefore collided, which in turn caused non-identical receiver argument rows to share an argument ID.

V2 uses the complete source span `(line_start, line_end, column_start, column_end)` in extension AST/callsite identity. Argument IDs use the parent callsite ID, a stable syntax path (`receiver`, `argument[i]`, `positional[i]`, `keyword[i]`, `token[i]`, or `redirection_target[i]`), and the argument's complete span. Values, labels, and random data are excluded from identity. Repeated equal values and same-line arguments remain distinct by syntax position/span.

## Binding correction

V1 used `ast.walk()` over the complete Python assignment target. For an attribute target such as `ws.cell(... value=proj[...] if proj[...] ...).border`, this traversed call arguments embedded inside the target expression and incorrectly emitted each `proj` load as a local assignment binding. Identical rows could therefore occur without duplicate top-level AST traversal.

V2 recognizes only Python binding target patterns: `Name(Store)`, recursively nested list/tuple targets, and starred targets. Attribute and subscript stores mutate an object and do not declare local variables. Exact duplicate semantic bindings are emitted once deterministically; a non-identical row sharing an ID raises an error.

## RSA Full observation

Input inventory: `results/graph/rsa_inventory_v1/`  
Historical failing run: `results/graph/rsa_mg1_full_extended_v1/`  
Validated v2 run: `results/graph/rsa_mg1_full_extended_v2/`

**OBSERVED:** 100 skills and 375 files were processed. V2 emitted 8,893 AST entities, 3,286 callsites, 3,530 argument facts with 3,530 unique IDs, and 2,857 binding facts with 2,857 unique IDs. The argument semantic multiset is exactly equal to v1 (3,530 rows; zero missing/extra when identity-only fields are excluded). Python assignment bindings match all 556 parser-derived binding targets exactly, with zero missing or extra rows. V1's 781 assignment-origin rows contained 225 false/duplicate rows produced by descending into non-binding attribute/call target syntax. Every non-null fact callsite and every fact AST parent joins to the materialized baseline tables.

Independent validation reports zero duplicate IDs, invalid spans, foreign-key errors, and case-isolation errors. Baseline-versus-Extended comparison completed under `results/graph/rsa_mg1_full_comparison_v2/`. These are extraction-integrity observations, not maliciousness accuracy.

## Remaining limitations

Static syntax does not establish runtime object identity, execution, reachability, dataflow, intent, or risk. Dynamic/computed expressions remain unresolved. Peak memory remains unmeasured.
