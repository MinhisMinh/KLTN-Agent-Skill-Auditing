# MG1 Security Structure v1

**Date:** 2026-11-05  
**Status:** IMPLEMENTED and TESTED on harmless toy fixtures; Full SkillTrustBench/RSA execution is NOT VERIFIED.

## Scope

`mg1_security_structure_v1` is a separately versioned structural-evidence extension. It does not replace or mutate MG1 v1, `mg1_multilang_graph_v2`, or `mg1_multilang_graph_v2_1`. It emits no risk edge, behavior claim, reachability claim, dataflow claim, label, or severity.

The extractor records Python call arguments, Shell command tokens/redirections/pipelines/wrappers, JavaScript/TypeScript calls/constructors/receivers, resource targets, lexical bindings, and script/config/module references. Literal, variable, expression, and unknown values remain distinct. Dynamic expressions, starred arguments, computed syntax, and unresolved scope carry explicit uncertainty. Secret-like values are not persisted as normalized target values.

All analyzed source is untrusted data. The implementation only reads bytes and invokes inert parsers (`ast`, Tree-sitter, `json`, `tomllib`, and PyYAML safe loading). It never imports, executes, sources, installs, or contacts anything referenced by a skill.

## Outputs and contracts

Required facts are `argument_facts.parquet`, `target_facts.parquet`, `binding_facts.parquet`, and `reference_facts.parquet`. Supporting artifacts are `ast_entities.parquet`, `callsites.parquet`, `file_coverage.parquet`, `callsite_coverage.csv`, `skill_coverage.csv`, `binding_resolution_distribution.csv`, `unsupported_unresolved_distribution.csv`, `extraction_limitations.csv`, `annotation_template.csv`, `manifest.json`, and `validation.json`.

Every fact includes `case_id`, `relative_path`, an AST entity and/or callsite ID, a source span, evidence reference, resolution status, uncertainty flags, and schema version. IDs are SHA-256 identities over versioned structural inputs. The validator checks exact schemas, artifact and source file hashes, unique 64-hex IDs, spans, case/file isolation, parent foreign keys, resolution enums, inventory provenance, and duplicate records.

Resource targets are syntax facts only. A file path or URL does not prove that data was read, written, sent, received, or successfully accessed.

## Binding semantics

- Python: imports, local assignments, function parameters, imported-name shadowing, and unresolved identifier references.
- Shell: local assignments and environment-prefix assignments remain distinct; `$name` is not automatically classified as a process-environment secret. General Shell scope, positional parameters, sourced bindings, aliases, and indirect expansion remain limited.
- JavaScript/TypeScript: import identifiers, lexical declarations, parameters, and conservative shadowing. Runtime object identity, heap aliases, prototypes, callbacks, and dynamic computed members remain unresolved.
- JSON/YAML/TOML: nested key hierarchy and value type are parser-derived. YAML uses representation-node marks; JSON/TOML attach bounded lexical key spans to parser-derived paths and explicitly fall back to file-level spans when an exact key token cannot be located.

## Validation boundary

Tests validate deterministic extraction behavior, false-positive controls, malformed syntax handling, duplicate filenames across cases, symlink controls, and absence of parser-triggered file/process/network side effects. These tests establish software behavior on fixtures, not Precision/Recall or security-detection accuracy. Full-corpus coverage and runtime are OBSERVED only after a reproducible local run.

## Methodological decision

The corresponding entry in `docs/research_decisions.md` is Proposed. Approval is TBD; implementation and tests do not mark the research decision Accepted.
