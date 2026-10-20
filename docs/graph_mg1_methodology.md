# MG1 Python AST Structure Methodology

**Date:** 2026-10-20  
**Status:** Implemented Python structural graph extension; no behavioral or risk-edge inference.

## Purpose and interpretation boundary

MG1 augments an immutable MG0 graph with versioned Python AST entities and direct structural containment. It supports later source-to-sink and policy research without claiming calls, data flow, reachability, runtime behavior, policy conflict, vulnerability, or malicious intent.

MG1 does not create `CALLS`, `DATA_FLOWS_TO`, `REACHES`, `CONFLICTS_WITH`, or `RISK_EDGE`. A syntactic `Call` node records a call expression and, when available, its dotted callee text. It does not resolve or prove the function invoked at runtime.

## Inputs and safe parsing

MG1 reads:

- an already validated MG0 graph;
- the immutable P1 `file_features.parquet` and `dataset_manifest.json`;
- selected Python bytes from the canonical SkillTrustBench ZIP.

Before parsing, MG1 verifies the complete archive SHA-256 against the P1 dataset manifest and each selected Python member against its P1 byte size and file SHA-256. A configurable source-byte limit is checked from ZIP metadata before a member is decompressed. MG1 decodes only files recorded as UTF-8 text. Python source is passed to the standard-library `ast.parse` function as inert text. Benchmark modules are never imported, compiled for execution, invoked, or used to install dependencies.

The adapter projects no benchmark judgment, risk label, source, family, review metadata, split assignment, or equivalent label/provenance field. No source snippets are exported.

## Graph extension

MG1 preserves every MG0 node and edge ID. New IDs use canonical SHA-256 identities under `mg1_python_ast_v1` and include case, file, parser, AST kind, source location, and deterministic traversal ordinal.

### Node kind

`ASTEntity` represents retained Python structure:

- module root;
- `FunctionDef`, `AsyncFunctionDef`, `Lambda`, and `ClassDef`;
- `Import` and `ImportFrom` declarations;
- syntactic `Call` expressions;
- `If`, loop, `Try`, `With`, and `Match` control structures.

Attributes contain the parser version, AST kind, line/column span, and limited structural metadata. Declaration names, imported module names, and syntactic dotted callees are evidence metadata and are not automatically approved as machine-learning predictors.

### Edge kinds

- `FILE_HAS_AST_ROOT`: a Python File node contains its parsed `Module` root.
- `AST_CONTAINS_ENTITY`: the nearest retained AST ancestor structurally contains the retained child entity.

Both edge types use `static_structure` provenance. Every edge is case-scoped and file-scoped. Global AST, function, module, or capability nodes are prohibited, preventing cross-case graph connections.

## Coverage and failure semantics

`graph_coverage.csv` extends MG0 coverage with Python-file, parsed-file, parse-error, unavailable, entity-limit, AST-node, root-edge, and containment-edge counts. A syntax error produces explicit `parse_error` coverage and no AST nodes for that file. Missing or failed AST analysis never implies that the case is safe.

The retained-entity limit is configurable and recorded in the manifest. Reaching it is reported as `parsed_entity_limit_exceeded`; output is explicitly partial for that file.

Validation checks:

- archive and per-file hashes;
- MG0/P1 file-key reconciliation;
- deterministic and unique IDs;
- valid edge endpoints and node-type/provenance contracts;
- exactly one File root edge per Module node;
- exactly one retained-parent edge per non-Module AST node;
- zero cross-case edges;
- zero prohibited metadata fields;
- declared absence of predicted risk and behavioral edges.

## Command

```powershell
python -m auditor.graph build-mg1 `
  --mg0-dir results/graph/mg0_trial_001 `
  --p1-dir results/eda/skilltrustbench_v1_0_p1_static_v1 `
  --archive-path Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip `
  --output-dir results/graph/mg1_trial_002

python -m auditor.graph validate --graph-dir results/graph/mg1_trial_002
```

## Limitations and next step

MG1 supports Python only. It retains selected structural entities rather than every AST node. Names and syntactic callees are unresolved lexical evidence: aliases, monkey-patching, dynamic dispatch, imports, decorators, and runtime mutation can change their meaning. The graph has no def-use, control-flow, interprocedural, or cross-file resolution.

MG2 may add reviewed source/sink definitions, simple intraprocedural def-use candidates, and policy relations. Each new relation must distinguish direct syntax from analysis-derived candidates, preserve unknown states, and remain separate from case-level benchmark labels.
