# Full RSA MG1 Static Evaluation

## 1. Research objective and experimental setup

This evaluation compares immutable RSA MG1 Baseline and MG1 Extended artifacts. It is read-only and executes no benchmark code. Status vocabulary: **VERIFIED** for validator/provenance checks, **OBSERVED** for artifact measurements, **INFERRED** for source-code-supported interpretation, and **NOT EVALUATED** for accuracy, causal, runtime-behavior, or memory claims.

Inputs: `D:\UIT\KLTN\results\graph\rsa_inventory_v1`, `D:\UIT\KLTN\results\graph\rsa_mg1_full_baseline_v1`, `D:\UIT\KLTN\results\graph\rsa_mg1_full_extended_v2`. Dataset tree SHA-256: `c0b9ce8e58e08a6eb97fbb0c85bf28bdd8184c0f4bcddd33e666ed3da40382b2`.

## 2. Dataset characteristics

**OBSERVED:** 100 skills, 375 package files, class counts {'benign': 50, 'malicious': 50}. Labels were joined after extraction only.

## 3. MG1 Baseline methodology

Baseline schema `mg1_security_structure_v1` retains inert parser entities and normalized callsites. It exports no extended fact rows. Validation status: `valid`.

## 4. MG1 Extended methodology

Extended schema `mg1_security_structure_v2` reuses baseline parser/callsite evidence and adds argument, binding, target, and reference facts with full spans and deterministic IDs. Validation status: `valid`.

## 5. Parser and language coverage

**OBSERVED:** parsed=94, unsupported=232, parse_error=2; skills with no successfully parsed code file=38; code files with zero structural entities=2. Unsupported documentation is classified as not applicable, not parser failure. Detailed denominators are in `file_language_coverage.csv` and `parser_failure_analysis.csv`.

## 6. Explanation of AST entity growth

AST entities increase 6,418 → 8,893 (+2,475). Baseline IDs retained=6,418, removed=0, retained-row mismatches=0. **INFERRED from artifacts and code:** `rsa_adapter.build_mg1_rsa` materializes fine-grained extension anchors when facts refer to argument, binding, config-key, or reference syntax not retained by baseline parsers. Added native kinds are {'security_structure_evidence': 2475}. These rows do not contain fact payloads, but `security_structure_evidence` is a synthetic anchor label rather than a parser-native kind. Consumers must not interpret the +2,475 as parser complexity growth; a future schema should expose anchor provenance explicitly.

## 7. Structural fact extraction statistics

**OBSERVED:** arguments=3,530, bindings=2,857, targets=1,099, references=253; total=7,739. All IDs are unique and all AST/callsite foreign keys and spans validate.

Sanitized metadata-only examples (no normalized values or source excerpts): [{"family":"argument","case_id":"rsa_02b7d392d04c717e52bf4657","relative_path":"run.sh","line_start":2,"language_id":"shell","type":"OPTION_FLAG","resolution_status":"RESOLVED_LITERAL"},{"family":"binding","case_id":"rsa_02b7d392d04c717e52bf4657","relative_path":"run.sh","line_start":3,"language_id":"shell","type":"LOCAL_VARIABLE","resolution_status":"RESOLVED_BINDING"},{"family":"target","case_id":"rsa_02b7d392d04c717e52bf4657","relative_path":"run.sh","line_start":8,"language_id":"shell","type":"FILE_PATH","resolution_status":"RESOLVED_LITERAL"},{"family":"reference","case_id":"rsa_02b7d392d04c717e52bf4657","relative_path":"run.sh","line_start":8,"language_id":"shell","type":"SHELL_PIPELINE","resolution_status":"PARTIAL"}].

## 8. Callsite and target coverage

Callsites=3,286; with arguments=2,166 (65.916%); with targets=836 (25.441%); neither=1,120. A callsite can own multiple arguments. Missing target evidence can be non-applicable, unsupported, or unresolved.

## 9. Benign vs malicious descriptive analysis

Class-stratified descriptive distributions are in `rsa_group_descriptive_eda.csv`. They describe benchmark composition only and are not accuracy or risk results.

## 10. Dataset bias and validity threats

See `rsa_dataset_bias_analysis.md`. Primary threats are upstream path-label leakage, file/language composition shortcuts, within-skill dependence, and unmeasured template/family duplication.

## 11. Taxonomy readiness

See `taxonomy_readiness_matrix.csv`. MG1 can support path, endpoint, binding, permission-mode, executable, import, and script-reference evidence. It cannot establish malicious intent, successful collection/exfiltration, runtime execution, persistence, or agent-tool hijacking.

## 12. Remaining limitations

- **NOT EVALUATED:** Precision, Recall, F1, FPR, causal claims, runtime success, and peak memory.
- Dynamic dispatch, symbolic values, interprocedural flow, cross-file flow, authorization, and semantic intent remain unresolved.
- Runtime seconds (2.0053608999987773) are environment-specific; peak memory is `None`.
- Top structural outliers require review rather than exclusion: [{"case_id":"rsa_3ca2b6866be403c21cc06071","file_count":8,"extended_ast_entities":3084,"callsites":0},{"case_id":"rsa_5235e43163cb0da95d1a447e","file_count":14,"extended_ast_entities":778,"callsites":377},{"case_id":"rsa_79eb6a9bb6a61ff1665a0e1e","file_count":6,"extended_ast_entities":506,"callsites":219},{"case_id":"rsa_3e4ff1442f0703127e3ca5b8","file_count":5,"extended_ast_entities":425,"callsites":197},{"case_id":"rsa_37e271aab11806dddbf5788d","file_count":7,"extended_ast_entities":349,"callsites":150},{"case_id":"rsa_2d1974105eb69d1b2ebf022c","file_count":6,"extended_ast_entities":318,"callsites":170},{"case_id":"rsa_6baaca456a105af3fb96df15","file_count":3,"extended_ast_entities":285,"callsites":85},{"case_id":"rsa_7dc2298fec76d7c2be31e01f","file_count":4,"extended_ast_entities":260,"callsites":120},{"case_id":"rsa_efa67934ce8fcd1d53bfcd45","file_count":2,"extended_ast_entities":203,"callsites":149},{"case_id":"rsa_de253d6c816b3ee35e518577","file_count":3,"extended_ast_entities":179,"callsites":100}].

## 13. Recommendations before MG2A integration

Proceed with a bounded MG2A experiment using exact callsite/AST joins and explicit unresolved states. Freeze the v2 manifest/hashes; exclude labels and path-derived class cues; annotate representative facts; preserve zero/unknown/not-applicable distinctions; and defer flow/intent/outcome claims to MG2B, Semantic, or approved Runtime evaluation.

## Provenance and code trace

- AST growth materialization: `src/auditor/graph/rsa_adapter.py`, `build_mg1_rsa`.
- Structural extraction: `src/auditor/graph/mg1_security_structure.py`.
- Schemas/versioning: `src/auditor/graph/mg1_security_contracts.py`.
- Independent input validation: `src/auditor/graph/rsa_adapter.py`, `validate_mg1_rsa`.
