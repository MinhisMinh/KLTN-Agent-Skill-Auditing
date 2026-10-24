# MG2 Multilingual Migration Plan

**Date:** 2026-10-23  
**Status:** MG2B multilingual v2 and MG2 Integration v2 implemented; later stages remain Proposed and unchanged.

1. **MG2A merge:** retain Python `mg2a_operations_v1` and join the validated non-Python `mg2a_multilang_operations_v2` delta through the published comparison/merge contract. Never deduplicate by path, line, type, or callee alone.
2. **Evidence eligibility:** only resolved imports/globals and carefully bounded syntactic Shell rules are candidates for stronger downstream analysis. Shadowed, dynamic, direction-ambiguous, and unsupported-resolution rows retain uncertainty.
3. **Shell dataflow:** initially support only same-command/simple-pipeline dependencies, direct assignments, command substitution, and unambiguous `<`/`>` redirection. Shell aliases, sourced functions, `eval`, indirect expansions, process substitution, and complex pipelines remain `UNRESOLVED` or `NOT_SUPPORTED`.
4. **JS/TS dataflow:** initially support intraprocedural identifier assignments, direct arguments/returns, exact imported API bindings, and simple member access. Closures, callbacks, promises, destructuring beyond tested bindings, prototype mutation, dynamic property access, and inter-module flow remain unresolved.
5. **Status discipline:** unsupported language semantics must be `NOT_SUPPORTED` or `UNRESOLVED`, never `NOT_OBSERVED`. Missing candidates do not imply safety.
6. **Policy assessment:** MG2C-v2 may assess only normalized operation types against independently approved task policies. Network direction uncertainty and authorization remain separate.
7. **MG3-v2:** consume a newly validated MG2 multilingual integration contract. Do not mix v1 and v2 deltas informally or regenerate candidates from unvalidated operations.
8. **MG5-v2 features:** possible additions are language, resolution status, catalog rule family, uncertainty categories, and supported-flow state. IDs, source/family/splits, benchmark labels, and review metadata remain forbidden predictors.
9. **MG4 labels:** multilingual operation/edge reviews require evidence-validity, relationship, authorization, and risk dimensions, plus verified negatives. Skill-level labels cannot supervise them.
10. **GNN gate:** MG6 remains blocked from comparative claims until independently adjudicated edge-level labels contain both classes under the frozen grouped split.

MG2B multilingual conservative dataflow is now implemented under `mg2b_multilang_flows_v2` and validated at `results/graph/mg2b_multilang_full_v2/`. It is a non-Python delta: 26,368 flows were observed (26,312 Shell, 56 JavaScript, and 0 TypeScript), with 1,297 statically supported and 25,071 unresolved candidates. The zero TypeScript result is not safety evidence. See `docs/graph_mg2b_multilang_methodology.md` for denominators, integrity results, and limitations.

MG2 Integration v2 now binds Python v1 and non-Python v2 as disjoint immutable inputs under `mg2_unified_multilang_graph_v2`. It publishes exact hashes, a checked Python-v1-to-MG1-v2.1 AST mapping, ordered evidence, explicit no-policy coverage, and `mg3_multilang_input_interface_v2`. Existing MG3/MG4/MG5 artifacts remain unchanged.

The recommended next implementation is **MG3 Risk Edge Candidates v2**. It must consume only the validated multilingual interface, preserve `STATICALLY_SUPPORTED` and `POSSIBLE_BUT_UNRESOLVED` as evidence states, keep policy availability separate, emit only separately versioned `UNREVIEWED` candidates, and create no human labels or model predictions.
