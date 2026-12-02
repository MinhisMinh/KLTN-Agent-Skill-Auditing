# Research Decision Log

**Updated:** 2026-10-27. Decisions below are PROPOSED unless explicitly approved by the researchers. Do not silently change status to Accepted.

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

## DEC-2026-016 — Represent MG2A as a compact, uncertainty-preserving operation delta
- **Date:** 2026-10-20
- **Status:** Proposed; implemented for the MG2A pilot
- **Owner:** TBD
- **Supersedes:** None
- **Context:** MG1 is approximately one million nodes and edges. MG2A needs scope-aware operation evidence without duplicating MG1 or claiming runtime behavior.
- **Options considered:** Copy complete MG1 into every stage; emit operations without graph provenance; emit compact operation-node and AST-to-operation edge deltas referencing immutable MG1 IDs.
- **Decision and rationale:** Emit `operations.parquet` plus compact `Operation` node and `AST_REPRESENTS_OPERATION` edge deltas. Use a reviewed, versioned catalog and preserve shadowed, unbound, dynamic, and approximate-network states.
- **Consequences:** Storage is proportional to detected operations, MG1 IDs remain stable, and later MG2B/MG2C stages can join by operation and AST IDs. Consumers must retain MG1 and must not interpret a candidate as execution, dataflow, policy conflict, or maliciousness.
- **Evidence:** `docs/graph_mg2a_methodology.md`; `src/auditor/graph/mg2_*.py`; `tests/test_graph_mg2a.py`.

## DEC-2026-017 — Limit MG2B v1 to conservative intraprocedural def-use evidence
- **Date:** 2026-10-20
- **Status:** Proposed; implemented for the MG2B pilot
- **Owner:** TBD
- **Supersedes:** None
- **Context:** Source/sink API co-occurrence does not establish dataflow, while unrestricted whole-program analysis would add unsupported relationships and unbounded cost.
- **Options considered:** Link all co-occurring source/sink operations; implement whole-program alias/call-graph analysis immediately; begin with per-file lexical-scope def-use and explicit uncertainty.
- **Decision and rationale:** Emit `STATIC_DATA_DEPENDENCY` only when a supported expression/variable path connects MG2A operations within one file and scope. Reassignment kills prior definitions; branch, loop, unknown-return, and projection uncertainty is retained; unsupported constructs are counted.
- **Consequences:** MG2B provides traceable conservative candidates and stable evidence paths, but cannot establish runtime execution, cross-function/cross-file flows, successful transfer, policy conflict, or malicious intent. `NOT_OBSERVED` is not safety evidence.
- **Evidence:** `docs/graph_mg2b_methodology.md`; `src/auditor/graph/mg2_dataflow.py`; `src/auditor/graph/mg2b_builder.py`; `tests/test_graph_mg2b.py`.

## DEC-2026-018 — Require independently supplied policy for MG2C conflicts
- **Date:** 2026-10-20
- **Status:** Proposed; implemented for the MG2C pilot
- **Owner:** TBD
- **Supersedes:** None
- **Context:** Skill documentation and benchmark annotations are untrusted or post-hoc data and cannot establish the authorized task/permission boundary.
- **Options considered:** Infer policy from Skill documentation or labels; apply one illustrative policy to every benchmark case; require an explicit trusted policy and preserve a no-policy unresolved state.
- **Decision and rationale:** MG2C evaluates policy conflicts only when a versioned policy is explicitly supplied. Without one, emit `UNRESOLVED`/`NOT_EVALUATED` assessments rather than violations. Use lexical path and local URL normalization without host filesystem or network access.
- **Consequences:** Policy experiments are reproducible and avoid circular label leakage, but benchmark-wide policy-conflict rates remain TBD until researchers approve task-policy bindings. A conflict remains a static authorization mismatch, not malicious intent or runtime proof.
- **Evidence:** `docs/graph_mg2c_methodology.md`; `src/auditor/graph/mg2_policy.py`; `src/auditor/graph/mg2c_builder.py`; `tests/test_graph_mg2c.py`.

## DEC-2026-019 — Publish MG2 as immutable deltas through a hashed MG3 interface
- **Date:** 2026-10-20
- **Status:** Proposed; implemented for the MG2 integration pilot
- **Owner:** TBD
- **Supersedes:** None
- **Context:** MG3 needs a stable input boundary across MG1 and MG2A/B/C without duplicating the approximately 144 MB MG1 pilot dependency or accepting mismatched stage outputs.
- **Options considered:** Materialize a new combined graph; pass unverified stage directories informally; publish a versioned contract containing exact schemas, joins, hashes, interpretation constraints, and compact joined coverage.
- **Decision and rationale:** Use `mg3_input_interface_v1` to reference immutable upstream tables by path, SHA-256, size, row count, schema, primary key, and declared joins. Require independent stage validation plus cross-stage provenance, global delta uniqueness, evidence-reference, and case-locality checks.
- **Consequences:** MG3 receives an auditable, storage-efficient interface and cannot silently combine incompatible runs. The contract remains location-specific and consumers must retain upstream artifacts. Moving artifacts requires a separately regenerated integration bundle; risk inference remains outside MG2.
- **Evidence:** `docs/graph_mg2_integration.md`; `docs/graph_mg2_evaluation_plan.md`; `src/auditor/graph/mg2_integration.py`; `tests/test_graph_mg2_integration.py`; `results/graph/mg2_integration_pilot_001/`.

## DEC-2026-020 — Keep MG3 as a transparent unreviewed-candidate layer
- **Date:** 2026-10-20
- **Status:** Proposed; implemented for the MG3 pilot
- **Owner:** TBD
- **Supersedes:** None
- **Context:** Later graph learning needs reviewable security-relevant relationships, but MG2 contains static evidence rather than edge-level malicious ground truth. Promoting co-occurrence, policy conflicts, or unresolved operations directly to positive labels would conflate hypotheses with verified behavior or intent.
- **Options considered:** Label all high-impact/co-occurring operations as risk edges; train a GNN immediately from case labels; emit only deterministic candidates whose MG2 prerequisites and uncertainty remain auditable.
- **Decision and rationale:** MG3 emits versioned `UNREVIEWED` candidates only from supported/partial MG2B flows, prohibited/potential MG2C assessments, or unresolved high-impact operations. It uses no probability scores, deduplicates semantic endpoints, normalizes evidence, and regenerates candidates during validation.
- **Consequences:** The output supports human annotation and transparent baselines without manufacturing ground truth. Candidate recall is bounded by MG2 coverage; policy-unavailable cases can produce review workload but no conflict claim. MG4 must obtain independent edge annotations and leakage-safe evaluation before training.
- **Evidence:** `docs/graph_mg3_methodology.md`; `src/auditor/graph/mg3_*.py`; `tests/test_graph_mg3.py`; `results/graph/mg3_pilot_002/`.

## DEC-2026-021 — Separate MG4 multidimensional review from optional binary targets
- **Date:** 2026-10-20
- **Status:** Proposed; implemented as MG4 annotation infrastructure, pending supervisor approval and real review
- **Owner:** TBD
- **Supersedes:** None
- **Context:** MG3 candidates are static hypotheses, while case-level benchmark labels cannot determine whether a particular relationship is valid, authorized, or risky. Treating unannotated/absent edges as negatives would introduce false negatives and label leakage.
- **Options considered:** Promote case labels to edges; collapse one reviewer verdict directly into binary labels; preserve independent evidence/relationship/policy/risk dimensions and derive binary targets only from consensus or adjudicated eligible reviews.
- **Decision and rationale:** Use `mg4_annotation_v1` with two independent reviews and explicit adjudication. Export positives only from valid, supported `CONFIRMED_RISK` reviews and verified negatives only from valid, supported `BENIGN_OR_AUTHORIZED` reviews. Exclude uncertain, unresolved, insufficient, invalid, unsupported, and single-review outcomes. Reuse the frozen P1.5 grouped split strictly for partitioning.
- **Consequences:** Candidate precision can be estimated after review, but recall/F1 remain suppressed without a separately reviewed complete reference set. Family/group IDs, case labels, review notes, and identifiers cannot become predictive features. A real gold-standard dataset remains TBD.
- **Evidence:** `docs/graph_mg4_methodology.md`; `src/auditor/graph/mg4_*.py`; `tests/test_graph_mg4.py`; `results/graph/mg4_pilot_002/`.

## DEC-2026-022 — Evaluate MG5 only on independently adjudicated candidate-edge labels
- **Date:** 2026-10-20
- **Status:** Proposed; infrastructure implemented, real supervised evaluation blocked pending MG4 labels
- **Owner:** TBD
- **Supersedes:** None
- **Context:** MG3 Full contains 6,858 static candidates but no confirmed risk edges. Skill-level labels and candidate existence cannot supervise edge-level classification without leakage or semantic label error.
- **Options considered:** Train from SkillTrustBench judgments; treat every candidate as positive and absent pairs as negative; require MG4 consensus/adjudicated positives and verified negatives under the frozen grouped split.
- **Decision and rationale:** Build label-free pre-adjudication features for every MG3 candidate, but fit/evaluate MG5 only after a validated `mg4_edge_dataset_v1` supplies both classes. Use the P1.5 grouped split without row-level fallback; keep identifiers, family/source data, review metadata, and benchmark labels outside predictors; distinguish reviewed-candidate classification recall from candidate-generation recall.
- **Consequences:** Transparent rule coverage and the MG6 interface are available now, while real accuracy, model, and ablation claims remain blocked. Optional scikit-learn models fit preprocessing on train only. Unknown or unannotated pairs never become negatives.
- **Evidence:** `docs/graph_mg5_methodology.md`; `docs/graph_mg5_evaluation_plan.md`; `src/auditor/graph/mg5_*.py`; `tests/test_graph_mg5.py`; `results/graph/mg5_features_full_v1/`; `results/graph/mg5_baselines_full_v2/`.

## DEC-2026-023 — Version binding-aware MG1 evidence separately from historical multilingual v2
- **Date:** 2026-10-23
- **Status:** Proposed; implemented for MG1 multilingual v2.1
- **Owner:** TBD
- **Supersedes:** None
- **Context:** Conservative MG2A resolution needs bounded import, declaration, assignment, parameter, computed-member, Shell flag, and wrapper-target evidence that historical MG1 multilingual v2 did not retain.
- **Options considered:** Mutate historical v2 outputs; re-read sources directly inside MG2A; add a separately versioned inert structural-evidence contract.
- **Decision and rationale:** Keep historical v2 immutable and publish `mg1_multilang_graph_v2_1`. The extension records only bounded syntax metadata and continues to prohibit benchmark execution, behavior claims, dataflow, labels, and risk edges.
- **Consequences:** MG2A can audit aliases and shadowing from a validated graph input. Existing consumers may continue accepting v2, while binding-aware MG2A requires v2.1 evidence. Rebuilding v2.1 is required when its parser contract changes before publication.
- **Evidence:** `docs/graph_mg1_multilang_methodology.md`; `src/auditor/graph/parsers/tree_sitter_parser.py`; `src/auditor/graph/mg1_multilang_contracts.py`; `tests/test_graph_mg2a_multilang.py`.

## DEC-2026-024 — Publish multilingual MG2A as a conservative non-Python delta
- **Date:** 2026-10-23
- **Status:** Proposed; implementation, integration tests, and Full validation complete
- **Owner:** TBD
- **Supersedes:** None
- **Context:** Python MG2A v1 is already validated and consumed downstream, while preliminary Shell/JS/TS suffix rules overstate identity and can create false positives.
- **Options considered:** Rebuild every language including Python under v2; append syntax matches to v1; retain Python v1 and publish a separately validated non-Python delta with explicit resolution uncertainty.
- **Decision and rationale:** Preserve MG2A v1 as authoritative for Python. Emit only Shell, JavaScript, and TypeScript operations under `mg2a_multilang_operations_v2`, requiring language-aware command/import/global resolution, explicit shadow/dynamic states, stable provenance, and a merge/comparison contract.
- **Consequences:** Downstream stages are not regenerated automatically. More language coverage becomes available without duplicate Python evidence, but operation candidates remain static evidence and require separate MG2B/MG3 versions plus independent MG4 annotations before supervised claims.
- **Evidence:** `docs/graph_mg2a_multilang_methodology.md`; `docs/graph_mg2_multilang_migration_plan.md`; `src/auditor/graph/mg2a_multilang_*.py`; `tests/test_graph_mg2a_multilang.py`.

## DEC-2026-025 — Publish MG2B multilingual v2 as a conservative non-Python dataflow delta
- **Date:** 2026-10-23
- **Status:** Proposed; implementation, synthetic tests, representative trial, Full build, and independent validation complete
- **Owner:** TBD
- **Supersedes:** None
- **Context:** MG2A multilingual v2 exposes 186,077 Shell/JavaScript/TypeScript operation candidates, but source/sink co-occurrence does not establish a data relationship and MG1 v2.1 does not retain complete expression arguments or identifier-use nodes.
- **Options considered:** Pair co-occurring operations; mutate Python MG2B v1; infer flows only from retained containment; publish a separate non-Python delta that reparses only manifest-bound hashed source bytes and grounds every endpoint in MG2A.
- **Decision and rationale:** Preserve Python MG2B v1 and publish `mg2b_multilang_flows_v2`. Require exact MG1 v2.1/MG2A v2 provenance, inert Tree-sitter parsing, same-file intraprocedural evidence, source-specific propagation paths, deterministic IDs, explicit budgets, and uncertainty preservation. Missing flows remain coverage outcomes, not negatives or safety evidence.
- **Consequences:** Shell/JS/TS candidates can be reviewed and later integrated without changing v1 consumers. General interprocedural, callback/promise, cross-file, complete alias/property, implicit, and complete Shell expansion flows remain unsupported. MG2 Integration v2 must bind v1 and v2 explicitly before MG3 v2; current MG3/MG4/MG5 remain unchanged.
- **Evidence:** `docs/graph_mg2b_multilang_methodology.md`; `src/auditor/graph/mg2b_multilang_*.py`; `tests/test_graph_mg2b_multilang.py`; `results/graph/mg2b_multilang_trial_v2/`; `results/graph/mg2b_multilang_full_v2/`.

## DEC-2026-026 — Integrate multilingual MG2 as hashed base plus provenance-preserving deltas
- **Date:** 2026-10-23
- **Status:** Proposed; implementation, dedicated tests, representative trial, Full build, and independent Full validation complete
- **Owner:** TBD
- **Supersedes:** None; preserves `mg3_input_interface_v1` for existing consumers
- **Context:** MG3 v2 needs one coherent view over MG1 v2.1, Python MG2A/B v1, non-Python MG2A/B v2, and compatible MG2C evidence. Python v1 AST IDs differ from MG1 v2.1 IDs, while duplicating the two-million-node structural graph would add storage without new evidence.
- **Options considered:** Rebuild Python under multilingual v2; join by path/line heuristics; physically concatenate every base and delta table; publish a hash-bound zero-copy base plus canonical operation/flow/evidence tables and an explicit exact-evidence AST mapping.
- **Decision and rationale:** Publish `mg2_unified_multilang_graph_v2` and `mg3_multilang_input_interface_v2`. Preserve source operation/flow IDs and origin, map Python AST endpoints only by exact case/path/full-span/evidence identity, materialize only integration deltas, retain ordered evidence and uncertainty, and represent absent trusted policy as unavailable rather than safe.
- **Consequences:** MG3 v2 can consume one deterministic multilingual contract without altering v1 or duplicating MG1. Consumers must retain the referenced source artifacts and verify hashes. Python evidence has source-specific detail, MG2C remains Python-only/no-policy in the available Full run, TypeScript has operation but no observed Full flow coverage, and no MG2 field is an edge label or risk prediction.
- **Evidence:** `docs/graph_mg2_integration.md`; `src/auditor/graph/mg2_integration_multilang_*.py`; `tests/test_graph_mg2_integration_multilang.py`; `results/graph/mg2_unified_multilang_trial_v2/`; `results/graph/mg2_unified_multilang_full_v2/`.

## DEC-2026-027 — Keep SEM1 infrastructure synthetic, content-minimized, and separate from MG2
- **Date:** 2026-10-24
- **Status:** Proposed; infrastructure implemented and mock-validated, live validation TBD
- **Owner:** TBD
- **Supersedes:** None
- **Context:** Semantic-model connectivity needs reproducible orchestration and observability before any untrusted benchmark content is transmitted to an external service.
- **Options considered:** Send benchmark samples during infrastructure setup; use an unconstrained agent loop; validate only a deterministic benign request with metadata-only persistence.
- **Decision and rationale:** Implement a fixed LangGraph smoke-test workflow using synthetic input, authenticated transport, bounded retries/concurrency, content-free checkpoints/artifacts, and optional metadata-only LangSmith traces.
- **Consequences:** SEM0/SEM1 can validate infrastructure without creating semantic findings or modifying MG2. Live Kaggle compatibility, data-transfer approval, prompt contracts, and SEM2 evaluation remain TBD.
- **Evidence:** `docs/semantic_sem0_sem1.md`; `notebooks/llmhosting_sem0_sanitized.ipynb`; `src/auditor/semantic/`; `tests/test_semantic_*.py`.

## DEC-2026-028 — Separate grounded semantic claims from deterministic MG2 retrieval candidates
- **Date:** 2026-10-27
- **Status:** Proposed; implementation and synthetic validation complete, live/full pilot blocked
- **Owner:** TBD
- **Supersedes:** None
- **Context:** LLM-derived intended-behavior claims and static MG2 evidence have different uncertainty and provenance. Missing evidence cannot establish safety, and retrieval overlap cannot establish contradiction.
- **Options considered:** Ask the model for direct risk labels; treat every claim/evidence overlap as alignment; publish exact-span claims and transparent case-scoped retrieval hypotheses for later adjudication.
- **Decision and rationale:** Use `sem2_claims_v1` plus `sem2_claim_evidence_candidates_v1`, strict source-span validation, deterministic post-validation IDs, preserved MG2 statuses, explicit no-match rows, and a versioned SEM3 handoff.
- **Consequences:** SEM2 is reproducible and reviewable without manufacturing labels. Semantic completeness/precision and contradiction judgments remain unevaluated. A real MG2-linked run requires restoration of every manifest-bound upstream artifact.
- **Evidence:** `docs/semantic_sem2_methodology.md`; `src/auditor/semantic/sem2/`; `tests/test_semantic_sem2_*.py`; `results/semantic/sem2_claims_pilot_v1/`.

## DEC-2026-029 — Bind SEM2 reuse to validated source segments and extraction identity
- **Date:** 2026-10-27
- **Status:** Proposed; implementation and deterministic fault-injection validation complete
- **Owner:** TBD
- **Supersedes:** None; legacy case-level checkpoints remain recognizable but are not trusted as segment cache entries
- **Context:** Time-limited Kaggle sessions make case-level caching costly and unsafe when failures, source changes, or model/prompt/configuration changes occur.
- **Options considered:** Reuse every case-level record; cache raw responses; checkpoint only validated segments under a complete source/model/prompt/schema/inference identity.
- **Decision and rationale:** Use `sem2_checkpoint_v2`, transactional segment records, strict cached-claim revalidation, immutable deterministic plans, independently validated batches, and an offline no-LLM merge.
- **Consequences:** Completed segments can resume without repeat calls, while failed or identity-mismatched records cannot masquerade as successes. Plans must be regenerated when extraction identity changes, and SQLite remains a single-workstation rather than distributed-worker coordination mechanism.
- **Evidence:** `docs/semantic_sem2_full_run.md`; `src/auditor/semantic/sem2/checkpoint.py`; `src/auditor/semantic/sem2/full_run.py`; `tests/test_semantic_sem2_full_run.py`.

## DEC-2026-030 — Require server-enforced JSON Schema decoding for SEM2 live extraction
- **Date:** 2026-10-27
- **Status:** Proposed; implemented pending researcher approval and one-case live verification
- **Context:** Multiple Qwen2.5-Coder-14B SEM2 responses were not valid JSON; some, but not all, reached the 1,024-token completion limit.
- **Proposal:** Use an explicitly identified constrained transport with a closed, versioned claim-response schema; use `guided_json_vllm` for the observed vLLM `0.6.3.post1` deployment; perform a synthetic capability probe before benchmark loading; never fall back to unconstrained decoding.
- **Reason:** Prevent format drift while retaining independent source-span, grounding, privacy, and schema validation.
- **Consequences:** Prompt v2, structured-output transport/schema identity, inference fingerprint, and `sem2_batch_plan_v3` require new plan/checkpoint namespaces. Existing plans and checkpoint identities remain immutable. Confirmed `finish_reason=length` remains the only truncation signal.
- **Approval:** TBD.

## DEC-2026-031 — Recover SEM2 claim text deterministically from source anchors
- **Date:** 2026-10-27
- **Status:** Proposed; implemented pending one-case live verification and researcher approval
- **Context:** A valid guided-JSON response for `case_00000` cited lines 15–20 but supplied claim text that was not a contiguous quotation of those lines, correctly causing `UNGROUNDED_CLAIM_TEXT` and a failed batch.
- **Proposal:** Remove `claim_text` from the model-response contract. Require the smallest inclusive global source-line span plus controlled semantic fields, then recover persisted `claim_text` exactly from those source lines. Reject model-supplied quotes, malformed/reversed/out-of-segment/blank anchors, sensitive anchored content, and every invalid claim without partial salvage.
- **Reason:** Line anchors are easier for constrained decoding to reproduce faithfully than Markdown-rich multiline quotations, while deterministic recovery preserves exact evidence rather than weakening grounding.
- **Consequences:** Prompt v3, source-anchor structured-output v3, a new extraction fingerprint, and `sem2_batch_plan_v4` are required. Persisted `sem2_claims_v1`, MG2 contracts, SEM1, and v1–v3 plans/checkpoints remain unchanged. Semantic appropriateness and completeness of a valid anchor still require evidence-preserving review.
- **Approval:** TBD.

## DEC-2026-032 — Constrain SEM2 anchor endpoints to nonblank source lines
- **Date:** 2026-10-27
- **Status:** Proposed; implemented pending successful v5 one-case verification and researcher approval
- **Context:** The first source-anchor live pilot produced valid constrained JSON but cited blank line 100 as both endpoints for claim index 7. Validation correctly failed the entire segment with `INVALID_SOURCE_SPAN`; the v4 plan, checkpoint, and validated partial artifact remain immutable evidence.
- **Proposal:** Enumerate the segment's nonblank global line numbers in the request-specific JSON Schema for both source endpoints, retain the independent blank-span validator, and explicitly prohibit blank endpoints in prompt v4.
- **Reason:** Prevent a structurally unsupported anchor during constrained decoding without accepting, filtering, repairing, or reinterpreting a failed claim.
- **Consequences:** Source-anchor structured-output v4 and `sem2_batch_plan_v5` are required. The first nonblank-anchor plan at 1,024 output tokens (v5 artifact namespace) was confirmed truncated; the independently validated live gate therefore uses a new v6 artifact namespace and fingerprint with 2,048 output tokens. All v1–v5 identities remain untouched. Semantic appropriateness and completeness still require evidence-preserving review.
- **Approval:** TBD.

## DEC-2026-033 — Publish MG1 security structure as a versioned evidence-only extension

- **Date:** 2026-11-05
- **Status:** Proposed; implementation and harmless-fixture tests complete, Full corpus evaluation TBD
- **Owner:** TBD
- **Supersedes:** None; preserves MG1 v1 and MG1 Multilang v2/v2.1
- **Context:** MG2A and security-oriented EDA need source-grounded call arguments, targets, bindings, and references that the immutable MG1 structural contracts do not fully retain.
- **Options considered:** Mutate MG1 v2.1; infer resource behavior in MG2A; publish a separately versioned syntax-only extension with explicit uncertainty and provenance.
- **Decision and rationale:** Publish `mg1_security_structure_v1`, retain literal/variable/expression/unknown distinctions, require source spans/evidence/IDs/resolution, prohibit behavior/dataflow/risk claims, and keep RSA labels outside extraction.
- **Consequences:** Existing artifacts and consumers remain valid. RSA and SkillTrustBench may be evaluated read-only through adapters, but extraction coverage is not detector accuracy. Exact config spans, general symbolic resolution, Full RSA observations, and independent annotation remain TBD.
- **Evidence:** `docs/mg1_security_structure_v1.md`; `docs/rsa_mg1_evaluation.md`; `src/auditor/graph/mg1_security_structure.py`; `src/auditor/graph/rsa_adapter.py`; `tests/test_graph_mg1_security_structure.py`; `tests/test_rsa_adapter.py`.

## DEC-2026-034 — Version MG1 security fact identity by complete syntactic occurrence

- **Date:** 2026-11-05
- **Status:** Proposed; implementation, regression tests, RSA Full rebuild, and independent validation complete
- **Owner:** TBD
- **Supersedes:** DEC-2026-033 identity details only; historical v1 artifacts remain immutable
- **Context:** RSA Full v1 exposed three non-identical receiver-argument ID collisions in nested JavaScript method chains and three identical false Python binding pairs from broad assignment-target traversal.
- **Options considered:** Deduplicate all matching IDs after extraction; add values/random salts to IDs; retain start-only call identity; version the contract using full spans and stable syntax occurrence while correcting binding-target semantics.
- **Decision and rationale:** Publish `mg1_security_structure_v2`. Use complete spans for extension AST/callsite IDs, syntax paths plus spans for argument IDs, and only actual Python Store binding patterns. Values and benchmark labels remain excluded from identity.
- **Consequences:** V2 IDs are intentionally not comparable to v1 IDs. V1 remains independently readable/validatable. RSA Full v2 has zero duplicate argument/binding IDs and preserves the complete v1 argument semantic multiset; false Python bindings are removed.
- **Evidence:** `docs/mg1_security_structure_v2.md`; `src/auditor/graph/mg1_security_contracts.py`; `src/auditor/graph/mg1_security_structure.py`; `tests/test_graph_mg1_security_structure.py`; `results/graph/rsa_mg1_full_extended_v2/`.

## DEC-2026-035 — Add IOC evidence and opt-in threat-intelligence as a separate graph delta

- **Date:** 2026-11-14
- **Status:** Proposed; implementation, mocked tests, offline pilot, dry-run and independent validation complete
- **Owner:** TBD
- **Supersedes:** None
- **Context:** Semantic claims and code operations do not preserve normalized network indicators or time-scoped external threat-intelligence metadata, while external lookup itself has privacy/quota implications.
- **Options considered:** Embed IOC fields in existing MG2 artifacts; treat every URL regex hit as executed/malicious; publish a provenance-preserving IOC contract and separately gated threat-intelligence delta.
- **Decision and rationale:** Keep MG/SEM artifacts immutable. Publish `ioc_records_v1`, `vt_enrichment_v1`, and `ioc_graph_delta_v1`; require exact source provenance and unique case/path/span links; default VT to offline dry-run; prohibit uploads/submissions and separate static, threat-intelligence, and runtime semantics.
- **Consequences:** IOC evidence can be independently validated and later fused without changing source graph status. Live VT remains explicit opt-in; human-verified IOC accuracy, symbolic endpoint resolution, public-suffix completeness, canonical fusion, and runtime confirmation remain TBD.
- **Evidence:** `docs/ioc_threat_intelligence_methodology.md`; `docs/architecture_multiview.md`; `src/auditor/ioc/`; `tests/test_ioc_*.py`; `results/ioc/ioc_offline_pilot_20261114_v4/`; `results/ioc/ioc_vt_dry_run_20261114_v4/`; `results/ioc/ioc_graph_delta_pilot_20261114_v4/`.

## DEC-2026-036 — Bind directory-backed IOC extraction to dataset-native identity and MG2 provenance

- **Date:** 2026-11-14
- **Status:** Proposed; implementation, tests, RSA smoke, Full run, dry-run and independent validation complete
- **Owner:** TBD
- **Supersedes:** None; extends DEC-2026-035 without changing ZIP inputs or v4 artifacts
- **Context:** RSA is a directory-backed dataset with existing stable case IDs and dataset-specific MG1/MG2 artifacts. ZIP-only extraction cannot preserve this identity, and using SkillTrustBench MG2 would create invalid cross-dataset links.
- **Options considered:** Repackage RSA as ZIP; generate unrelated IOC case IDs; join by Skill name; add a read-only directory adapter bound to RSA inventory/tree hashes and RSA MG2 schemas.
- **Decision and rationale:** Add `--benchmark-dir`, reuse the RSA inventory identity function, reject symlinks/path escapes, record all exclusions, and allow contextual linking only when RSA directory, MG2A and MG2B share the exact dataset tree hash. Keep `--benchmark-zip` unchanged.
- **Consequences:** RSA IOC extraction is directly reproducible and supports case selection without dataset mutation. Directory identity for non-RSA layouts is separately namespaced. Human-reviewed accuracy, non-UTF-8 decoding policy and live VT remain TBD.
- **Evidence:** `src/auditor/ioc/inputs.py`; `src/auditor/ioc/extraction.py`; `tests/test_ioc_extraction.py`; `results/ioc/rsa_ioc_full_20261114_v3/`; `results/ioc/rsa_vt_dry_run_full_20261114_v5/`; `results/ioc/rsa_ioc_graph_delta_full_20261114_v3/`.

## DEC-2026-037 — Treat live VT lookup outcomes as time-scoped evidence with terminal provider rejections

- **Date:** 2026-11-14
- **Status:** Proposed; implementation, RSA live Full run, and independent validation complete
- **Owner:** TBD
- **Supersedes:** None; refines DEC-2026-035 live execution semantics
- **Context:** RSA live enrichment completed 37 report GET attempts. Two syntactically eligible domains received HTTP 400; retrying them on every resume would waste shared quota, while publishing privacy skips/errors as ThreatIntelReport nodes would overstate provider evidence.
- **Options considered:** Retry every non-404 response on resume; map HTTP 400 to NOT_FOUND; keep provider rejection as a terminal error checkpoint and publish graph report nodes only for actual FOUND/NOT_FOUND responses.
- **Decision and rationale:** Count every outbound attempt, including timeout/retry, before transport; checkpoint/cache terminal HTTP 400 without reclassification; retain it in enrichment/trace as error evidence; create ThreatIntelReport nodes only for FOUND/NOT_FOUND. Keep NOT_FOUND distinct from benign and prohibit runtime/risk claims.
- **Consequences:** Resume does not spend quota repeatedly on provider-rejected lookups, live artifacts retain complete status provenance, and the graph delta contains only actual provider response evidence. HTTP 400 root cause remains provider-side/lookup-specific and is not interpreted as IOC invalidity or safety. Canonical fusion and human-reviewed IOC accuracy remain TBD.
- **Evidence:** `results/ioc/rsa_vt_live_full_20261114T074114Z/`; `results/ioc/rsa_ioc_graph_delta_live_20261114T074114Z/`; `src/auditor/ioc/vt.py`; `src/auditor/ioc/graph.py`; `tests/test_ioc_vt.py`; `tests/test_ioc_graph_validation.py`.

## DEC-2026-038 — Version SEM2 hosting transport, prompt, and source decoding for RSA Full

- **Date:** 2026-11-18
- **Status:** Proposed; implementation, Full LIVE run, and independent validation complete; researcher approval TBD
- **Owner:** TBD
- **Supersedes:** None; historical SEM2 plans and checkpoints remain immutable
- **Context:** The new endpoint advertised `Qwen2.5-32B`; simple `guided_json` did not enforce the full nine-field schema, `response_format.json_schema` returned HTTP 404, and one RSA root `SKILL.md` was not valid UTF-8.
- **Options considered:** Weaken/repair invalid claims; continue the failing plan; require a server-compatible strict transport and version decoding semantics.
- **Decision and rationale:** Retain `sem2_claims_v1` unchanged; add `structured_outputs_vllm`, prompt v5 with explicit nine-field guidance, a synthetic full-contract preflight, strict CP1252 fallback after strict UTF-8, and include source-decoding identity in the inference fingerprint. Create new immutable plans whenever these identities or token budgets change.
- **Consequences:** RSA Full v4 completes 100/100 cases with schema/source validation, while v1-v3 remain historical evidence. The remote checkpoint and vLLM version remain TBD because the allow-listed API exposes only the served model name. Semantic precision/recall and modality/polarity correctness require human review.
- **Evidence:** `src/auditor/semantic/`; `tests/test_semantic_*`; `experiments/semantic/rsa_sem2_full_plan_v4/`; `results/semantic_archive/rsa_sem2_qwen32b_full_v4/final/`; `docs/experiments/rsa_semantic_full_results_v2.md`.

## DEC-2026-039 — Preserve explicit SEM2 source provenance and separate mapping from semantic review

- **Date:** 2026-11-18
- **Status:** Proposed; implementation, RSA backfill, archive migration, and tests complete; researcher approval TBD
- **Owner:** TBD
- **Supersedes:** None; preserves all historical IDs and immutable run bytes
- **Context:** RSA ingestion retained the original path only while deriving `skill_id`/`case_id`, then exposed only `rsa_.../SKILL.md` to SEM2. Claims were byte-grounded but manual reviewers could not navigate to the original folder, and historical experiments obscured the active production export.
- **Options considered:** reverse hashes or guess folder names; rerun model inference with path-bearing prompts; backfill from the known identity algorithm and source bytes while adding provenance before future inference.
- **Decision and rationale:** Keep `claim_id`, `case_id`, `skill_id`, and label-free public `document_path`; add explicit original dataset/folder/path and source-file checksum to ingestion/output; verify backfill using full-file and excerpt hashes; distinguish `VERIFIED`/`AMBIGUOUS`/`UNRESOLVED`; keep `review_status` and heuristic semantic flags independent. Publish only `results/semantic/current/` as active and move all prior result directories to recoverable `results/semantic_archive/` after a metadata-based dry-run inventory.
- **Consequences:** All 490 RSA claims are directly traceable with zero ambiguous/unresolved mappings. `VERIFIED` means source identity and evidence bytes match, not that action, target, category, modality, or polarity is semantically correct. Future SEM2 artifacts use versioned provenance-aware schemas; old immutable v1 artifacts remain readable in the archive.
- **Evidence:** `src/auditor/semantic/sem2/provenance.py`; `src/auditor/semantic/sem2/result_management.py`; `scripts/backfill_semantic_provenance.py`; `scripts/cleanup_semantic_results.py`; `tests/test_semantic_provenance_management.py`; `results/semantic/current/`; `results/semantic/cleanup_inventory.json`.

## DEC-2026-040 — Fuse RSA views through a label-free canonical evidence graph

- **Date:** 2026-11-18
- **Status:** Proposed; implementation, RSA Full build, deterministic rebuild, and independent validation complete; researcher approval TBD
- **Owner:** TBD
- **Supersedes:** None
- **Context:** SEM2, MG1/MG2, and IOC/VT expose compatible RSA identities but different evidence and uncertainty contracts. Risk auditing needs one case-queryable interface without turning retrieval, static analysis, or threat intelligence into runtime or risk conclusions.
- **Options considered:** Join by skill name; retain only positive findings; infer contradictions/exfiltration from co-occurrence; publish a manifest-bound graph with an exact crosswalk and candidate-only cross-view links.
- **Decision and rationale:** Require the shared RSA tree hash and exact `SKILL.md` identity; preserve upstream IDs/statuses; separate IOC identity from occurrence; materialize only upstream-supported code–IOC links; mark semantic–code relations unadjudicated; exclude benchmark labels and risk verdicts.
- **Consequences:** All 100 cases are queryable as `risk_evidence_pack_v1`; zero-evidence states remain distinct from unavailable/failed views. Integrity and determinism pass, but candidate quality and detector accuracy remain TBD. MG2C is explicitly absent.
- **Evidence:** `src/auditor/graph/canonical.py`; `tests/test_graph_canonical.py`; `results/graph/canonical/rsa_full_v1/`; `docs/experiments/rsa_canonical_graph_full_v1.md`.

## Decision entry template
## DEC-2026-041 — Publish RSA research statistics with explicit token and accuracy boundaries

- **Date:** 2026-11-19
- **Status:** Proposed; implementation, Full build, deterministic rebuild, and independent validation complete; researcher approval TBD
- **Owner:** TBD
- **Supersedes:** None
- **Context:** Thesis reporting needs one reproducible view across dataset bytes, SEM2, IOC, MG1, MG2A, MG2B, and the canonical graph without converting descriptive labels or static candidates into predictor evidence.
- **Options considered:** Copy prior report totals; rerun upstream pipelines; silently substitute a tokenizer; aggregate only validated immutable artifacts and report unavailable measurements explicitly.
- **Decision and rationale:** Publish `rsa_unified_research_statistics_v1`; recompute file/document statistics from read-only bytes; bind every join to the RSA fingerprint; label `ceil(characters/4)` as `ESTIMATED_TOKEN_PROXY`; retain model-reported prompt/completion usage separately; keep label-based bias tables descriptive-only; reuse the validated canonical graph without label joins.
- **Consequences:** Dataset, semantic, IOC, AST, operation, flow, case/file, runtime, and graph tables are reproducible. Exact Qwen2.5-32B document tokens, end-to-end wall time, historical peak RSS, and precision/recall/F1 remain `NOT EVALUATED`. Physical-line totals may differ from historical reports when line-count definitions differ and must retain the documented method.
- **Evidence:** `src/auditor/research/rsa_statistics.py`; `scripts/build_rsa_unified_research_statistics.py`; `tests/test_rsa_unified_research_statistics.py`; `results/graph/rsa_data/unified_research_statistics/full_v1/`.

## DEC-2026-042 — Use one canonical architecture for RSA Enhanced Stage 1

- **Date:** 2026-11-30
- **Status:** Proposed; documentation/source/artifact reconciliation complete; researcher approval TBD
- **Owner:** TBD
- **Supersedes:** Competing architectural descriptions only; does not supersede versioned method, result, manifest, or decision evidence
- **Context:** Multi-View evidence fusion is validated, but the repository contained a short Multi-View overview and a separate proposed RSA architecture with inconsistent source pins, VT count units, MG2C availability, IOC-delta merge wording, and integration status.
- **Options considered:** Keep both documents independently normative; create a third architecture document; reconcile the existing Multi-View document as the single architecture and retain the former proposal path as a redirect.
- **Decision and rationale:** Propose `docs/architecture_multiview.md` as the sole architecture reference. Extend only RSA Stage 1, retain the pinned upstream `SkillProfile → GeneratedTask` boundary and Stage 2–5 behavior, keep graph/hypothesis/retrieval data in sidecars, and require G0–G7 before advancing `VALIDATED` evidence to `INTEGRATED` RSA status.
- **Consequences:** SEM2, MG1/MG2, IOC/VT, and CEG Full V1 observations remain immutable. Risk Auditor, Top-K Retrieval, Graph-Grounded LLM, adapter, and Stage 2–5 integration remain `PROPOSED`/`BLOCKED`. The proposal redirect prevents two competing specifications while preserving historical links.
- **Evidence:** `docs/architecture_multiview.md`; `docs/experiments/rsa_canonical_graph_full_v1.md`; `results/graph/canonical/rsa_full_v1/`; RSA source commit `559986985e38f3d8743a217b69e37cb258c9b566`.

## DEC-2026-043 — Rank canonical static evidence before defensive hypothesis review

- **Date:** 2026-11-30
- **Status:** Proposed. Full RSA search and mock contract validation complete.
- **Decision:** Use the typed two-edge CEG flow motif, explicit operation signals and deterministic Top-M with complete candidate export. Constrain model output to review categories and validated evidence IDs.
- **Consequences:** Absent policy stays unknown. Live model quality and hypothesis-guided retrieval remain future work.
- **Evidence:** [Graph Search and Risk Auditor V1](rsa_risk_search_v1.md).

## DEC-2026-044 — Scope hypothesis-guided retrieval to typed CEG evidence

- **Date:** 2026-12-01
- **Status:** Proposed. Full supported-flow reconciliation and mock-input retrieval validation complete.
- **Decision:** Pin the complete Search candidate set and retrieve by same-case operation group. Rank and deduplicate before Top-K. Export context independently of path edges, with explicit missing entrypoint and trigger context.
- **Evidence:** [RSA Search Coverage and Hypothesis-Guided Retrieval V1](rsa_risk_retrieval_v1.md).

## DEC-2026-045 — Separate entrypoint evidence from execution reachability

- **Date:** 2026-12-01
- **Status:** Proposed. Full RSA source verification and packet enrichment complete.
- **Decision:** Add an immutable sidecar with documented, structural and inferred entrypoint references. Preserve V1 path semantics and unknown trigger status.
- **Evidence:** [Grounded Context Recovery V1](rsa_context_recovery_v1.md).

## DEC-2026-046 — Separate static benchmark profiles from executable handoff fixtures

- **Date:** 2026-12-01
- **Status:** Proposed. Pinned Pydantic validation and harmless Stage 2 mock handoff complete.
- **Decision:** Use an eight-field review profile and a separate evidence sidecar. Restrict optional model refinement to grounded claim selection. Exercise the original Stage 2 interface using a fixture with a known harmless task.
- **Evidence:** [RSA Profile Adapter and Claim Selection V1](rsa_profile_adapter_v1.md).

## DEC-2026-047 — Record evidence grades for review profile enrichment

- **Date:** 2026-12-01
- **Status:** Proposed. RSA Full 100-case schema validation and harmless fixture comparison complete.
- **Decision:** Retain evidence grades per populated field. Preserve original B1 artifacts and withhold executable targets and trigger predicates from review profiles.
- **Evidence:** [Profile Enrichment V1](rsa_profile_enrichment_v1.md).

## DEC-2026-048 — Separate script inventory and Stage 2 fixture utility

- **Date:** 2026-12-01
- **Status:** Proposed. Full RSA inventory audit and paired mock fixture comparison complete.
- **Decision:** Record existing, documented, and call-relationship evidence independently. Compare profile consumption on the pinned Stage 2 entry point with neutral synthetic fixtures and export a blinded review queue.
- **Evidence:** [Completeness V2](rsa_profile_completeness_v2.md).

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
