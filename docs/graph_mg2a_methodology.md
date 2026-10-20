# MG2A Security Operation Extraction Methodology

**Date:** 2026-10-20  
**Status:** Implemented static operation-candidate extraction; no dataflow, runtime, policy, maliciousness, or risk-edge claim.

## Purpose and evidence boundary

MG2A converts selected Python AST `Call` entities from MG1 into versioned, evidence-grounded `Operation` candidates. An operation means that a cataloged call expression is present in immutable source bytes. It does not mean the call executed, succeeded, transferred data, violated policy, or was malicious. `NETWORK_SEND` and `NETWORK_RECEIVE` are approximate API categories, not proof of direction, exfiltration, or receipt.

MG2A creates no behavioral dataflow edge. `AST_REPRESENTS_OPERATION` only records that an existing MG1 callsite supports a static operation classification.

## Inputs and immutable-source checks

The builder reads the valid MG1 graph, P1 `file_features.parquet`, and canonical ZIP. It verifies the MG1 schema/status, archive SHA-256, P1 file-table SHA-256, and each selected ZIP member's size and SHA-256. Source is decoded and passed only to `ast.parse`. Benchmark modules are never executed, imported, installed, or contacted. Only whitelisted P1 columns are loaded; benchmark labels, sources, families, attack patterns, rationales, and reviewer metadata are excluded.

## Extraction algorithm

1. Select cases deterministically from MG1 (all cases, or sorted `case_id` prefix for `--limit-cases`).
2. Stream MG1 nodes in bounded batches and index retained `Call` entities for selected cases by file and exact span.
3. Read eligible P1-parsed Python members from the ZIP after integrity checks.
4. Build lexical binding tables for modules, functions, lambdas, and classes. Imports resolve only when their root has one unambiguous import binding. Arguments, assignments, declarations, `global`, and `nonlocal` can shadow names.
5. Resolve dotted calls and direct `pathlib.Path(...).read_*`/`write_*` receiver calls against `mg2a_python_api_catalog_v1`.
6. Extract only catalog-relevant target arguments. Payloads are not exported. Literal targets are bounded to 512 characters; dynamic expressions retain only their AST type.
7. Join each candidate to its exact MG1 Call ID and emit one compact `Operation` node and one `AST_REPRESENTS_OPERATION` delta edge per operation row.

`open()` defaults to `FILE_READ`. Static `w`, `a`, or `x` modes produce `FILE_WRITE`; `+` produces read and write candidates. A dynamic mode produces possible read and write candidates with unresolved direction.

## Status semantics

- `RESOLVED`: lexical bindings support the catalog symbol.
- `SHADOWED`: an import-like spelling is also rebound in scope.
- `UNBOUND_NAME`: a qualified catalog spelling lacks a supporting import.
- `UNRESOLVED_DYNAMIC`: the callee shape is unsupported.

Resolved filesystem, process, environment, and dynamic-execution candidates use `STATICALLY_RESOLVED`. Network candidates use `APPROXIMATE_CATEGORY`. Shadowed/unbound candidates use `POSSIBLE_BUT_UNRESOLVED`. None is a runtime claim.

## Outputs

- `operations.parquet`: required MG2A operation contract.
- `operation_nodes.parquet`: compact `Operation` node delta.
- `operation_edges.parquet`: `AST_REPRESENTS_OPERATION` edges referencing MG1.
- `operation_coverage.csv`: per-case parsed/failed/unavailable, callsite, candidate, operation, uncertainty, and missing-endpoint counts.
- `operation_manifest.json`: versions, options, environment, hashes, counts, and negative behavioral/risk declarations.
- `operation_validation.json`: uniqueness, enums, endpoints, case isolation, topology, leakage, and count checks.

IDs are canonical SHA-256 under `mg2a_operations_v1`. MG0/MG1 artifacts and identities are not rewritten or duplicated.

## Supported and unsupported constructs

Supported v1 constructs include direct calls, absolute imports, `from` imports, aliases, lexical shadowing, nested scopes, calls in branches, literal target arguments, and direct `Path(...)` methods. Strings and comments are ignored.

Unsupported or deliberately conservative areas include wildcard/relative import resolution, arbitrary receiver type inference, instance alias propagation, monkey-patching, control-flow-sensitive rebinding, runtime import hooks, dynamic attributes, interprocedural resolution, and non-Python calls. Class-scope lookup and `global`/`nonlocal` are conservatively uncertain. Parse failures and missing AST are coverage states, never evidence of safety.

## Reproducibility

```powershell
python -m unittest tests.test_graph_mg2a -v

python -m auditor.graph build-mg2a `
  --mg1-dir results/graph/mg1_full_v1 `
  --p1-dir results/eda/skilltrustbench_v1_0_p1_static_v1 `
  --archive-path Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip `
  --output-dir results/graph/mg2a_pilot_003 `
  --limit-cases 10

python -m auditor.graph validate-mg2a `
  --mg2a-dir results/graph/mg2a_pilot_003 `
  --mg1-dir results/graph/mg1_full_v1
```

MG2B may consume `operations.parquet` and MG1/source evidence for conservative intraprocedural def-use paths. It must not infer source-to-sink relationships from operation co-occurrence.
