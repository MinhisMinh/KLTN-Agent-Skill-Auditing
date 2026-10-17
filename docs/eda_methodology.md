# SkillTrustBench EDA Methodology and Execution Plan

**Updated:** 2026-10-17
**Status:** P0, P1 and P1.5 Checkpoints 2–5 implemented and executed locally. Treat numerical outputs as OBSERVED for the recorded input hashes, not as externally validated benchmark claims.

## A. Purpose
Characterize the benchmark at CASE and FILE levels; quantify data quality, size, heterogeneity, security patterns, possible biases and auditing difficulty proxies. Use results to choose parsers, static-analysis views, context budgets and evaluation strata for the KLTN.

## B. Dataset manifest (fill from actual workspace)
| Field | Value |
|---|---|
| Dataset | SkillTrustBench |
| Reference | https://matrix.tencent.com/skilltrustbench/dataset |
| Canonical archive | `Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip` |
| Extracted root | `Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0/benchmark_full_v1.0/` |
| Release/revision/commit | Dataset metadata reports `v1.0`; cache identifier observed but not yet confirmed as a repository commit |
| Download method/date/license | Hugging Face cache metadata exists; exact download date and license remain TBD |
| Archive SHA-256 | `e1d8950ef01c3b24fa80e32101844abc8c5ab3a0a38525427e8b16f00a414ae4` |
| Ground truth | `ground_truth.json`; SHA-256 `46009af2edd1119901d4e0a1e139f5bf555c769b28b1a2fe2235051f6a902660` |
| Existing file-count CSV | `Project/skill_files_statistics.csv`; verified to describe the archive inventory, but it differs from the current extracted tree for three missing root manifests |

Never hardcode published totals as locally observed. Compare expected vs observed only after identifying the exact revision.

## C. Observation units and joins
- **Case/skill:** one benchmark sample, identified by stable `case_id` or dataset-specified key.
- **File:** a physical file within a case; use `(case_id, relative_path)` as a composite key.
- **Finding:** one rule/AST/API observation tied to case, file, line span and rule ID.
- **Label:** case-level ground truth, potentially multi-label; never count multi-label rows as independent cases.
- Use a normalized path; reject path traversal and symlink escape; avoid following links outside dataset root.

## D. Phase 0: read-only inventory and integrity
1. Inspect existing folder tree, CSV and metadata without modification.
2. Record all paths, extensions, file sizes, binary/text classification, symlinks and unreadable files.
3. Confirm JSON/JSONL schema (if present), data types, unique IDs, referential integrity, missing fields and label vocabularies.
4. Hash input files; flag exact duplicates (same bytes) separately from repeated content across different cases.
5. Track failed decodes, unsupported encodings, empty files, missing SKILL.md and orphaned metadata.
6. Record dataset revision and license. Do not execute any code inside cases.

## E. Feature dictionary
| Scope | Feature | Definition / notes |
|---|---|---|
| File | `size_bytes` | Byte length; include binary |
| File | `extension`, `role` | Extension and role (SKILL.md, script, config, reference, asset, other) |
| File | `is_text`, `decode_status` | Explicit detection/decoding outcome |
| File | `total_lines`, `blank_lines` | Physical line count; define trailing-newline convention |
| File | `code_lines`, `comment_lines` | Only for supported source languages; parser-dependent, NULL otherwise |
| File | `token_count` | Named tokenizer/version; NULL for non-text |
| File | `sha256` | File-level exact duplicate key |
| File | `ast_parse_ok`, `ast_nodes` | Only supported languages |
| File | `cyclomatic_complexity` | Tool/version, function-level aggregation definition required |
| File | `sensitive_api_hits` | Rule matches, NOT verified vulnerabilities |
| Case | `n_files`, `n_scripts`, `n_languages` | Case aggregation; scripts defined by role |
| Case | `total_bytes`, `total_lines`, `total_tokens` | Sum of eligible file-level measures, report exclusions |
| Case | `skill_md_lines`, `skill_md_tokens` | Dedicated SKILL.md measures |
| Case | `max_directory_depth` | Relative to case root |
| Case | `code_doc_ratio` | Supported code LOC / document LOC; handle zero denominator |
| Case | `n_risk_labels`, `risk_labels` | Preserve multi-label information |
| Case | `judgment`, `source`, `base_category` | Extract only if present in schema |
| Case | `obfuscation_indicators` | Encoding/entropy/heuristic indicators, not proof |
| Case | `near_duplicate_cluster` | Versioned method and threshold |
| Case | `context_budget_exceeded` | Compare total tokens against stated per-skill budget |

For LOC, report total, blank, comment and effective code separately. Do not count Markdown prose as executable code. For token counts, fix the tokenizer and explain truncation/overlap and reserved prompt budget. Binary assets contribute to bytes and file count, not text tokens.

## F. Seven analysis modules
1. **Integrity:** schema, completeness, parsing failures, missingness, duplicates.
2. **Structure:** file roles/extensions, depth, scripts per case, LOC, bytes.
3. **Content:** text/token lengths, code/document ratio, multilingual content, context overflow.
4. **Security labels:** judgment, risk taxonomy, multi-label count, co-occurrence, source/category cross-tabs.
5. **Code/API:** supported-language AST metrics, imports, subprocess/network/filesystem/API rules; distinguish match vs confirmed vulnerability.
6. **Semantic alignment (sampled):** normalize declared vs inferred capabilities; evidence spans; under-declaration as a hypothesis, not a maliciousness probability.
7. **Benchmark bias:** source-label shortcut, exact/near duplicates, family/template leakage, coverage gaps.

## G. Summary statistics and figures
For each numeric feature: count, missing count, median, mean, SD, P25, P75, P90, P95, P99, max; also report unit and denominator.
Suggested figures: label/source distributions; files-per-case histogram/ECDF; LOC and token distributions by judgment; file-role composition; label co-occurrence matrix; source × judgment heatmap; token budget overflow; duplicate cluster sizes; difficulty-stratified performance once available.
Avoid averages alone for heavy-tailed data. Inspect outliers, do not silently drop them.

## H. Statistical comparisons (after data validation)
- Three-label numeric comparison: Kruskal–Wallis; pairwise tests only with appropriate multiple-comparison adjustment.
- Binary associations: Fisher exact/odds ratio with confidence intervals.
- Continuous monotonic associations: Spearman rho with uncertainty.
- Multi-label co-occurrence: Jaccard and lift (plus absolute counts).
- Apply Benjamini–Hochberg for multiple tests; report effect sizes and denominators.
- Control for `source`/family and token length when interpreting label correlations.
These methods test associations, not causation.

## I. Audit difficulty: hypothesis and validation
Keep six axes separate: size, structure, semantic mismatch, behavior/API, evasion and annotation ambiguity.
Do NOT assert 'longer means harder'. Validate with actual parser-failure rate, false negatives, F1/Recall/FPR, latency, tokens and model disagreement.
Run difficulty-stratified baselines (rule-only, AST-only, Semantic-only, API-only, combined) and an ablation study on identical splits. Prefer family/source-aware splits when feasible; avoid template leakage.

## J. Output contracts
Recommended derived outputs under `results/eda/` (do not overwrite existing files):
- `dataset_manifest.json`: provenance, revision, hashes, versions and execution parameters
- `file_features.parquet`: one row per file
- `case_features.parquet`: one row per case
- `security_features.parquet`: one row per finding
- `data_quality_report.json`: errors, missingness, exclusions
- `figures/`: reproducible PNG/SVG charts
- `tables/`: descriptive CSV/Parquet tables
- `run_log.json`: command, duration, counts, warnings, seed, tool versions
- `eda_report.md`: claims supported by artifacts and commands
Only produce `security_features.parquet` after rules are implemented; don't fabricate empty findings as successful analysis.

## K. Recommended implementation sequence
**P0 — must do:** inspect real schema, inventory, hashes, missingness, LOC, token count, labels, duplicates, file/case tables.  
**P1 — useful:** AST parsing, supported-language complexity, sensitive API heuristics, encoding indicators, label/source relationships.  
**P2 — research-intensive:** semantic/code capability alignment, cross-file source–sink paths, stratified evaluation and ablations.  
**P3 — optional:** authorized isolated runtime verification, with synthetic canaries.

## L. Reproducibility and acceptance checks
- A fresh run reproduces counts and checksums on the same dataset revision.
- `n_files` summed over cases matches the enumerated case-owned files after explicit exclusions.
- Every case feature joins to an existing case ID; missing/orphan cases are reported.
- No benchmark code executed, no network access caused by parsing.
- Missing/unsupported metrics remain NULL, never misleading zero.
- Each plot/table has a generating script and source artifact.
- Re-running with unchanged inputs does not silently change results.

## M. Open decisions
- Exact upstream revision semantics and license: TBD. The local archive path and hash are now recorded above.
- The implemented offline tokenizer is `unicode_wordpunct_v1`. A model tokenizer and per-skill token budget remain TBD; current token counts must not be interpreted as model context usage.
- P1 AST v1 supports Python through the Python 3.12 standard-library AST. Additional AST languages remain TBD.
- Sampling size and grouping rules for deep semantic review: TBD.
- Whether suspicious is treated as separate class or collapsed for a particular binary baseline: TBD (report both task definitions if used).
- Who approves optional dynamic execution and lab configuration: TBD.

## N. Implemented P0 pipeline
The configuration-driven CLI is under `src/eda/`, with the local run configuration in `eda_config.json` and harmless synthetic tests under `tests/`.

The first recorded run is under `results/eda/skilltrustbench_v1_0_unicode_wordpunct_v1/`. Its manifest, run log and quality report are the authority for observed counts and parameters. The implementation:
- reads canonical case bytes from the ZIP without importing or executing them;
- refuses output paths inside `Project/Dataset/` and refuses to overwrite non-empty result directories;
- validates paths, archive metadata, ground-truth joins, decoding and archive/extraction reconciliation;
- produces file/case features, normalized label links, exact duplicates, root-manifest near duplicates and leakage clusters;
- distinguishes the eight Windows-normalized `compact:before` paths and three extracted-tree files absent from their archive-defined locations.

LOC uses Python tokenization for `.py` and a versioned lexical method for other supported source extensions. It is not yet AST-derived complexity. Near-duplicate clusters are candidates for review, not confirmed shared provenance.

## O. Implemented P1 static analysis
The first recorded P1 run is under `results/eda/skilltrustbench_v1_0_p1_static_v1/`. It reuses the canonical ZIP inventory and adds:
- Python 3.12 AST parse status, node count, maximum AST depth, function/class/import counts and decision-points-plus-one complexity;
- versioned structural API findings for Python calls and lexical API findings for supported non-Python code;
- indicators for long base64-like runs, dense escapes, long lines and high-entropy lines;
- `security_features.parquet`, with case/file keys, rule IDs, categories, symbols and source spans but no raw source snippets;
- per-file and per-case static feature aggregates;
- rule, judgment, source, risk-label and Python parse-status tables.

Observed coverage for this run is recorded in `static_analysis_report.json`: 10,483 Python files parsed, 140 Python parse errors, 5,337 non-Python code files analyzed lexically, and 25,681 static indicator rows. These counts are descriptive outputs of `p1_static_v1`; they do not establish vulnerabilities, intent or executed behavior.

Known limitations:
- only Python receives AST parsing;
- non-Python rules may match strings or comments;
- complexity is the declared pipeline metric, not a Radon score;
- encoding and API matches require validation before use as detection features;
- no source-to-sink flow, cross-file data flow or semantic capability alignment is implemented yet.

## P. P1.5 Checkpoint 2: benchmark bias and leakage
The recorded Module A run is under `results/eda/skilltrustbench_v1_0_p15_insights_v1/`. It reads only immutable P1 derived artifacts and records their SHA-256 values before checking them again after analysis. It does not read or execute benchmark source files.

OBSERVED for this run:
- The source-by-judgment table contains 5,520 cases from 9 sources. Source and judgment have uncorrected Cramer's V `0.7126439078375877`; conditional entropy `H(judgment | source)` is `0.6016219868960622` bits. Thirteen source-label cells are zero. These values describe association and possible shortcut risk, not causation.
- Existing P1 leakage relationships form 3,031 connected components. Of these, 1,050 are non-singletons, containing 3,539 cases, and 999 contain more than one judgment. A connected component can include transitive weak near-duplicate links; membership does not imply that every pair is equivalent.
- The deterministic random stratified split crosses 674 non-singleton components and involves 2,513 cases in those crossing components. The leakage-cluster grouped split has zero crossing components but does not retain every source in every partition.
- A whole-source holdout preserving all three judgments in train, validation and test is feasible for this revision. Its source assignment and case counts are recorded in `split_validation.json`.
- The source-only diagnostic reaches macro-F1 `0.6103154934706305` on the random-stratified test partition, `0.608843718170143` on the cluster-grouped test partition and `0.2943297279580465` on the source-holdout test partition. This baseline measures source shortcut signal and is not a security detector.

Evidence and denominators are in `dataset_bias_report.md`, `split_validation.json` and the CSV tables under the Checkpoint 2 output directory. Module B is recorded separately below; Modules C–D and the integrated readiness conclusions remain unexecuted pending later checkpoints.

## Q. P1.5 Checkpoint 3: static security signal validation
The recorded Module B run is under `results/eda/skilltrustbench_v1_0_p15_security_v1/`. It reads the immutable P1 derived artifacts, validates case/file/finding joins, and rechecks all 11 recorded input hashes after analysis.

OBSERVED for this run:
- 25,681 findings reconcile at both rule and category levels across 37,720 files and 5,520 cases; no P1 finding was truncated.
- Matcher-eligible case denominators differ by method: 5,137 cases for rules available to both Python AST and non-Python lexical analysis, 4,370 for Python-AST-only rules, and 2,497 for lexical-only rules. Encoding scans have 5,520 eligible cases but no code-LOC rate because they include non-code text.
- Eligible-case prevalence is 28.304% for `API_FILE_WRITE`, 27.565% for `API_DYNAMIC_CODE`, 20.459% for `API_PROCESS_EXEC`, and 19.661% for `API_NETWORK`. `API_PERSISTENCE` has zero findings among its eligible cases.
- Strong judgment associations occur for several rules, led by `API_DYNAMIC_CODE` with Cramer's V 0.579577. The tables stratify by source, joint source/judgment and positive-code-line quartiles (99, 219 and 417 lines) to expose confounding rather than treating label association as detector performance.

These signals indicate matched static patterns. AST names do not establish data flow or intent; lexical matches can occur in comments and strings; encoding patterns can be benign. False-positive rates require evidence review or later controlled validation.

## R. P1.5 Checkpoint 4: context, coverage, and labels
The successful run is under `results/eda/skilltrustbench_v1_0_p15_context_labels_v2/`. It uses `unicode_wordpunct_v1` proxy counts at 8,192, 16,384, 32,768 and 65,536 tokens; no model-context claim is made.

OBSERVED: 26.051%, 9.348%, 3.315% and 0.851% of 5,520 cases respectively exceed those proxy thresholds. Python AST success is 98.682% among 10,623 `.py` files. However, 1,150 cases lack a successfully parsed Python file, and all non-Python code remains lexical-only. Review metadata is conditionally populated: `manual_review_required` appears only for 899 suspicious cases and `previous_judgment` only for 310 suspicious-to-malicious transitions.

Implications: context selection must be evaluated under a chosen model tokenizer; Code AST View availability must be explicit per case; review/rationale/family metadata must be excluded from predictors; risk-label co-occurrence must retain the case denominator.

## S. P1.5 Checkpoint 5: benchmark readiness
The integrated evidence directory is `results/eda/skilltrustbench_v1_0_p15_complete_v1/`. It contains the required reports, tables and figures plus byte-identical provenance copies from Checkpoints 2–4.

PROPOSED readiness conclusion: the frozen benchmark is conditionally ready for leakage-aware static baseline experiments using the cluster-grouped split. It is not ready for final performance or deployment claims because Semantic View, non-Python ASTs, source-to-sink flow, reviewed false-positive estimates, model-token accounting and controlled ablations are not implemented.
