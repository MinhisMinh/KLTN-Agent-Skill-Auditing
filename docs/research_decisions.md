# Research Decision Log

**Updated:** 2026-10-17. Decisions below are PROPOSED unless explicitly approved by the researchers. Do not silently change status to Accepted.

## DEC-2026-001 — Use SkillTrustBench as the initial evaluation dataset
- **Status:** Proposed (dataset selected in discussion; formal revision/approval TBD)
- **Context:** Research focuses on third-party AI Agent Skill security auditing.
- **Proposal:** Profile and evaluate on SkillTrustBench; freeze an exact revision before reporting statistics.
- **Reason:** Aligns with user-selected benchmark and planned thesis evaluation.
- **Evidence:** User's dataset choice; `docs/research_context.md`; official dataset page.
- **Follow-up:** Inspect actual local dataset, license, labels, schema, checksum.

## DEC-2026-002 — Make CASE the primary analytical unit
- **Status:** Proposed
- **Context:** A skill may consist of multiple files; file counts alone cannot represent security samples.
- **Proposal:** Maintain both file-level and case-level features, joining on stable IDs.
- **Reason:** Avoid pseudo-replication and support label-aware evaluation.
- **Follow-up:** Confirm dataset case identifiers and mappings.

## DEC-2026-003 — Prioritize read-only EDA before audit model implementation
- **Status:** Proposed
- **Context:** Current known result is a file-type inventory; LOC, tokens, structure and bias not yet validated.
- **Proposal:** P0 integrity/schema/LOC/tokens/labels/duplicates; P1 AST/API heuristics; P2 semantic alignment and performance.
- **Reason:** Provides evidence for architectural and budget decisions.
- **Follow-up:** Produce reproducible case/file feature tables and descriptive report.

## DEC-2026-004 — Preserve three-view auditing architecture as thesis direction
- **Status:** Proposed implementation approach; architecture described in thesis proposal
- **Context:** Proposal describes Semantic, Code AST and API/Privilege views with fusion and LLM static reasoning.
- **Proposal:** Compare each view and combinations through controlled ablation; report evidence spans.
- **Reason:** Aligns experimental design with thesis objectives.
- **Follow-up:** Specify interface schemas, baselines and metrics after EDA.

## DEC-2026-005 — Treat benchmark skill contents as untrusted
- **Status:** Proposed operational safeguard
- **Context:** Skill packages may contain malicious instructions or executable payloads.
- **Proposal:** Read-only static analysis by default; no execution/import/install/network calls from samples.
- **Reason:** Prevents analysis tooling from triggering attacks.
- **Follow-up:** Define separate approval gate for sandbox dynamic testing.

## DEC-2026-006 — Share ChatGPT/Codex context via versioned Markdown
- **Status:** Proposed working convention
- **Context:** Codex VS Code can read `D:\UIT\KLTN`; automatic access to ChatGPT Project history is not established.
- **Proposal:** Maintain `AGENTS.md`, `docs/research_context.md`, `docs/eda_methodology.md`, and this decision log in Git.
- **Reason:** Reusable, reviewable, durable handoff.
- **Follow-up:** Copy into workspace, verify paths, ask Codex to read and summarize with file references.

## DEC-2026-007 — Use the ZIP as the canonical P0 inventory
- **Date:** 2026-10-14
- **Status:** Proposed; implemented for the first local P0 run
- **Owner:** TBD
- **Context:** The ZIP contains canonical paths that cannot be represented exactly by a normal Windows extraction, and the current extracted tree lacks three archive files.
- **Options considered:** Analyze the extracted tree directly; repair/re-extract before analysis; stream canonical bytes from the ZIP and reconcile the extracted tree separately.
- **Decision and rationale:** The implemented pipeline streams file bytes from the hashed ZIP and treats extraction state as a separate integrity feature. This preserves canonical paths and avoids silently omitting files.
- **Consequences:** File and case measurements describe archive contents. Local-path status is reported as exact, Windows-normalized or missing. The implementation does not modify the extracted dataset.
- **Evidence:** `results/eda/skilltrustbench_v1_0_unicode_wordpunct_v1/dataset_manifest.json`; `data_quality_report.json`; `file_features.parquet`.

## DEC-2026-008 — Use an offline lexical tokenizer for the initial P0 run
- **Date:** 2026-10-14
- **Status:** Proposed; implemented for the first local P0 run
- **Owner:** TBD
- **Context:** No model tokenizer has been approved, and `tiktoken` is not installed in the current environment.
- **Options considered:** Block all token analysis; install/select a model tokenizer now; use a deterministic offline lexical tokenizer with an explicit limitation.
- **Decision and rationale:** Use `unicode_wordpunct_v1` for reproducible descriptive token counts while leaving context-budget fields null.
- **Consequences:** These counts support relative corpus profiling but must not be reported as LLM context-window consumption. A later model-tokenizer run must use a distinct output directory and manifest.
- **Evidence:** `eda_config.json`; `dataset_manifest.json`; `case_features.parquet`.

## DEC-2026-009 — Limit P1 AST v1 to Python and label all rules as indicators
- **Date:** 2026-10-15
- **Status:** Proposed; implemented for the first local P1 run
- **Owner:** TBD
- **Context:** Python's standard-library AST is available locally, while tree-sitter, tree-sitter language bundles and Radon are not installed. The benchmark also contains several non-Python languages.
- **Options considered:** Install multi-language parsers before P1; analyze every language with regular expressions; use Python AST structurally and versioned lexical rules for supported non-Python files.
- **Decision and rationale:** Implement `python_ast_3_12_v1` for Python and `lexical_static_v1` indicators for supported non-Python code. Store evidence spans and matched symbols without raw snippets. Mark every output as a static indicator rather than a verified vulnerability.
- **Consequences:** Python receives structural complexity and call evidence. Other languages have lower-confidence lexical coverage that can match comments and strings. Cross-file flows and additional language ASTs are deferred.
- **Evidence:** `eda_config_p1.json`; `src/eda/static_analysis.py`; `results/eda/skilltrustbench_v1_0_p1_static_v1/static_analysis_report.json`; `security_features.parquet`.

## DEC-2026-010 — Use leakage-cluster grouping for primary benchmark evaluation
- **Date:** 2026-10-15
- **Status:** Proposed; implemented as a Checkpoint 2 comparison protocol
- **Owner:** TBD
- **Supersedes:** None
- **Context:** The P1.5 Module A run observes that a random stratified split crosses 674 non-singleton leakage components, involving 2,513 cases in those components. Source labels also carry substantial judgment information.
- **Options considered:** Use only a case-level random stratified split; group connected leakage components; hold out complete sources; report all three as complementary protocols.
- **Decision and rationale:** Use the leakage-cluster grouped split as the proposed primary evaluation protocol because it prevents known exact, family and accepted near-duplicate relationships from crossing partitions. Retain the random split as a leakage-sensitive diagnostic and the feasible source holdout as a stronger source-shift stress test.
- **Consequences:** The primary split has zero known crossing components but does not preserve every source in every partition. Connected components can contain transitive weak links, so results should include split composition and sensitivity to the clustering method. Source-only scores remain shortcut diagnostics, not detector performance.
- **Evidence:** `docs/p15_methodology.md`; `results/eda/skilltrustbench_v1_0_p15_insights_v1/dataset_bias_report.md`; `split_validation.json`; `tables/split_manifest.csv`; `tables/source_only_baseline_metrics.csv`.

## DEC-2026-011 — Evaluate static indicators with matcher-specific denominators
- **Date:** 2026-10-16
- **Status:** Proposed; implemented as a Checkpoint 3 descriptive protocol
- **Owner:** TBD
- **Supersedes:** None
- **Context:** P1 applies Python AST rules, non-Python lexical rules and decoded-text encoding rules to different file populations. An all-file denominator would misstate rule coverage and prevalence.
- **Options considered:** Use all cases/files for every rate; report only raw finding counts; use matcher-eligible cases and code lines while retaining all-case prevalence for comparison.
- **Decision and rationale:** Report both all-case and matcher-eligible case prevalence. Use known `code_lines` from matcher-eligible files for API rates per 1,000 lines. Mark encoding LOC rates not applicable because encoding scans include non-code text. Stratify by judgment, source, joint source/judgment and case code size.
- **Consequences:** Rates across rules with different eligibility populations must be compared with their denominators. Zero findings remain distinct from unsupported analysis. Static associations cannot be reported as verified vulnerabilities, false-positive rates or deployable detector performance.
- **Evidence:** `docs/p15_methodology.md`; `results/eda/skilltrustbench_v1_0_p15_security_v1/security_signal_report.md`; `security_validation.json`; `tables/security_signal_analysis.csv`; `tables/security_signal_by_source_judgment.csv`.

## DEC-2026-012 — Treat current token budgets as offline lexical proxies
- **Date:** 2026-10-17
- **Status:** Proposed; implemented as a Checkpoint 4 descriptive protocol
- **Owner:** TBD
- **Supersedes:** None
- **Context:** P0/P1 token counts use `unicode_wordpunct_v1`, while no model tokenizer, prompt reserve or output reserve has been selected.
- **Options considered:** Omit budget analysis; present lexical counts as model-context usage; analyze configurable proxy thresholds with an explicit interpretation boundary.
- **Decision and rationale:** Report strict-greater-than overflow proportions at 8,192, 16,384, 32,768 and 65,536 as offline-tokenizer proxies only. Require a separate model-tokenizer run before model-context or cost claims.
- **Consequences:** Current results can guide context-selection experiments but cannot establish whether a particular model request would overflow.
- **Evidence:** `results/eda/skilltrustbench_v1_0_p15_context_labels_v2/context_coverage_label_report.md`; `tables/context_budget_analysis.csv`; `p15_manifest.json`.

## DEC-2026-013 — Exclude conditional review metadata from predictor inputs
- **Date:** 2026-10-17
- **Status:** Proposed; implemented as a P1.5 interpretation boundary
- **Owner:** TBD
- **Supersedes:** None
- **Context:** `manual_review_required`, `previous_judgment`, `label_rationale` and family/review fields are populated for selected subsets and can encode annotation workflow or post-hoc label information.
- **Options considered:** Use every metadata field as a feature; drop optional metadata entirely; retain it for audit sampling and label-quality analysis while excluding it from predictors.
- **Decision and rationale:** Exclude review, rationale, previous-label and related post-hoc fields from deployable predictor inputs. Preserve them for annotation-quality analysis, sampling and provenance.
- **Consequences:** Evaluation avoids direct label-process leakage while retaining evidence about conditional annotation coverage.
- **Evidence:** `results/eda/skilltrustbench_v1_0_p15_context_labels_v2/tables/label_quality.csv`; `context_coverage_label_report.md`; `results/eda/skilltrustbench_v1_0_p15_complete_v1/eda_insights.md`.

## DEC-2026-014 — Scope MG0 evidence graphs per case and direct evidence only
- **Date:** 2026-10-20
- **Status:** Proposed; implemented for the MG0 trial
- **Owner:** TBD
- **Supersedes:** None
- **Context:** Risk-edge research needs a graph representation, while P1 currently provides file ownership and static indicator evidence but no validated call graph, data flow, policy conflict, runtime behavior, or risk-edge labels.
- **Options considered:** Create global capability nodes across cases; infer behavioral/risk edges from case labels; create independent per-case graphs containing only directly traceable P1 relationships.
- **Decision and rationale:** Scope every node and edge to one `case_id`; create only Skill containment, file/finding ownership, and non-encoding finding/capability-match edges. Use `(case_id, category, symbol)` for capability identity and exclude benchmark labels, provenance, review metadata and split assignments from graph features.
- **Consequences:** MG0 prevents graph connections across evaluation partitions and preserves evidence provenance, but it cannot represent calls, data flow, reachability, policy conflicts, runtime behavior or risk. Those relations require later evidence-producing stages.
- **Evidence:** `docs/graph_mg0_methodology.md`; `src/auditor/graph/`; `tests/test_graph_mg0.py`.

## DEC-2026-015 — Reparse hashed Python bytes for direct MG1 structure
- **Date:** 2026-10-20
- **Status:** Proposed; implemented for the MG1 trial
- **Owner:** TBD
- **Supersedes:** None
- **Context:** P1 records aggregate Python AST metrics and selected static findings, but it does not retain per-entity AST structure needed for graph research.
- **Options considered:** Infer entities from aggregate counts; modify or overwrite P1; reparse selected canonical Python bytes into a separate graph output after archive and file-hash verification.
- **Decision and rationale:** Preserve P1 and MG0, verify the canonical archive and file bytes against P1, then parse inert UTF-8 Python text with the standard-library AST. Retain declarations, imports, syntactic call sites and control structures with only file-root and nearest-retained-ancestor containment edges.
- **Consequences:** MG1 gains reproducible Python structure without executing Skills or deriving risk edges. It remains Python-only, identifiers are unresolved evidence metadata, and no call/data-flow/runtime meaning may be inferred from containment.
- **Evidence:** `docs/graph_mg1_methodology.md`; `src/auditor/graph/mg1_ast.py`; `tests/test_graph_mg1.py`.

## Decision entry template
### DEC-YYYY-NNN — Title
- **Date:** YYYY-MM-DD
- **Status:** Proposed | Accepted | Superseded | Rejected
- **Owner:** TBD
- **Supersedes:** None
- **Context:** ...
- **Options considered:** ...
- **Decision and rationale:** ...
- **Consequences:** ...
- **Evidence:** ...
