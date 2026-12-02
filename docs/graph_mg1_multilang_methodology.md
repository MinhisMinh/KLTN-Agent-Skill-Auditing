# MG1 Multilanguage Structural Analysis v2.1

**Date:** 2026-10-23  
**Status:** Implemented and tested. Historical `mg1_multilang_graph_v2` remains immutable; binding-aware `mg1_multilang_graph_v2_1` is the current MG2A-v2 input.

## Observed Full run

**OBSERVED (2026-10-23):** `results/graph/mg1_multilang_full_v2_1/` independently validates as `valid` for 5,520 cases and 37,720 files. It contains 1,933,219 AST entities, 965,446 callsites, and exact aggregate Python-v1 retained-kind parity. Of 17,974 eligible files, 17,649 produced structure; explicit statuses include 322 parse errors, 9 entity-limit partial parses, and 3 time-budget failures. Validation found zero duplicate graph IDs, orphan endpoints/callsites, cross-case edges, malformed/invalid AST attributes, forbidden fields, or prohibited behavioral edges. The build took 632.50 seconds; peak memory was not instrumented.

## Scope and evidence boundary

MG1 multilingual extends immutable MG0 nodes and edges with inert syntax structure for Python, Shell, JavaScript, TypeScript, JSON, YAML, and TOML. Markdown, TXT, and HTML remain document/semantic inputs. Syntax is evidence of source structure only: it is not a runtime call, behavior, dataflow, policy decision, maliciousness label, or risk edge.

Benchmark modules and scripts are never executed, imported, sourced, compiled for execution, or used to install dependencies. Parsing reads verified bytes from the canonical ZIP with no network access. No source snippet, benchmark label, source/family field, reviewer metadata, or split assignment is exported.

## Versioned parser registry

- Python: standard-library `ast`, retaining MG1-v1 kinds and exact aggregate kind-count parity.
- Shell: `tree-sitter==0.25.2` and `tree-sitter-bash==0.25.1`.
- JavaScript/JSX: `tree-sitter-javascript==0.25.0`.
- TypeScript/TSX: `tree-sitter-typescript==0.23.2`.
- JSON: standard-library `json` validation plus bounded key structure.
- YAML: PyYAML `SafeLoader` representation nodes; no custom object construction.
- TOML: standard-library `tomllib` validation plus bounded key structure.

`.sh` is recognized by extension. Unregistered extensions `""`, `.bash`, and `.command` may be recognized from a bounded first-line `sh`/`bash`/`dash`/`ksh`/`zsh` shebang. Documents are not reclassified merely because they contain code-like text.

## Normalized graph contract

Every retained `ASTEntity` records case/file identity, language, parser name/version, native syntax kind, normalized kind, source span, bounded syntactic symbol, resolution status, evidence reference, and static parse status. Normalized kinds are `MODULE`, `FUNCTION`, `CLASS`, `IMPORT`, `CALL`, `COMMAND`, `ASSIGNMENT`, `CONDITIONAL`, `LOOP`, `TRY`, `DATA_LITERAL`, `CONFIG_ENTRY`, and `OTHER`; native kinds are preserved.

Only two structural edge kinds are added:

- `FILE_HAS_AST_ROOT`: a File owns one successfully parsed language root.
- `AST_CONTAINS_ENTITY`: nearest retained syntax ancestor contains an entity.

MG0 IDs remain unchanged. New IDs are schema-versioned SHA-256 identities containing case, file hash, language, parser, native/normalized kind, ordinal, and span. All relationships are file- and case-scoped. No `CALLS`, `DATA_FLOWS_TO`, `REACHES`, `CONFLICTS_WITH`, or `RISK_EDGE` is created.

Version 2.1 adds bounded JS/TS import bindings, CommonJS `require` bindings, declarations, assignments, function parameters, computed string-literal member names, and Shell option flags/wrapper targets. Dynamic computed members remain unresolved. This is a separately versioned structural-evidence extension for conservative MG2A alias/shadow checks; historical v2 artifacts are not rewritten.

## Resource and failure semantics

Default limits are 16 MiB source bytes, 10,000 retained entities, AST depth 512, and 5,000 ms parser time. Tree-sitter uses its parser timeout; other adapters measure elapsed parsing and discard over-budget output. All traversal is iterative. Decode failures, syntax errors, parser unavailability, source limits, entity/depth limits, and time limits are explicit coverage states. Partial entity/depth-limit results remain marked partial. Missing structure never implies safety.

Outputs include graph nodes/edges, file/case/language coverage, parser registry, normalized callsites, an MG2A interface contract, Python-v1 comparison, manifest, and validation report. `callsites.parquet` includes syntactic calls, Shell commands, and narrowly scoped property/redirection evidence; it is not an operation label.

## Commands

```bash
python -m auditor.graph build-mg1-multilang \
  --mg0-dir results/graph/mg0_full_v1 \
  --p1-dir results/eda/skilltrustbench_v1_0_p1_static_v1 \
  --archive-path Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip \
  --mg1-v1-dir results/graph/mg1_full_v1 \
  --output-dir results/graph/mg1_multilang_full_v2_1

python -m auditor.graph validate-mg1-multilang \
  --graph-dir results/graph/mg1_multilang_full_v2_1
```

## Interpretation limits

Tree-sitter recovery is treated as a parse error when an error node remains. Python/JS/Shell names are lexical syntax, not runtime identities. Aliases, reassignments, prototypes, monkey-patching, shell aliases, sourced definitions, conditional binding, and inter-file resolution can remain uncertain. Structured configurations receive structure only and are not treated as executable ASTs. Increased parser coverage is not evidence of improved security recall.
