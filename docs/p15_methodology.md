# P1.5 Insight Validation Methodology

**Updated:** 2026-10-16
**Status:** Checkpoints 2 and 3 implemented and executed. Modules A and B only; Checkpoints 4–5 are not executed.

## Inputs and boundary

Checkpoint 2 reads the immutable P1 artifacts under `results/eda/skilltrustbench_v1_0_p1_static_v1/`. It does not read or execute benchmark source files. Input SHA-256 values and schemas are recorded in `p15_manifest.json` and rechecked after analysis.

The observation unit for source-label analysis and splits is CASE. Duplicate clusters are connected components. A connected component can contain transitive weak links and is not evidence that every pair of cases is equivalent.

## Source-label analysis

- Preserve `normal`, `suspicious` and `malicious` as separate labels.
- Report every source-label cell, including zeros.
- Percentages use the source case count as denominator.
- Proportion intervals use two-sided Wilson intervals at the configured confidence level.
- Per-source uncertainty is summarized with Shannon entropy in bits.
- Overall association uses Pearson's contingency statistic and uncorrected Cramér's V. This is descriptive association, not causation.

The source-only baseline learns the majority judgment for each source from the training partition and falls back to the global training majority for unseen sources. It is a shortcut diagnostic and must not be used as a deployable security feature.

## Duplicate and leakage evidence

Evidence is reported separately:

- Strong exact: complete case fingerprint and normalized root `SKILL.md` hash.
- Dataset metadata: non-null `family_id`.
- Weak approximate: accepted root-manifest near-duplicate edges.
- Supporting file reuse: non-empty exact file hashes across cases.

Existing leakage clusters combine exact, family and near-duplicate relationships. Mixed labels and sources are descriptive properties of these connected components.

## Deterministic split protocols

All splits use seed 42 and configured 70/15/15 target fractions.

1. `random_stratified_split` is a diagnostic reference. It stratifies each judgment independently and permits cluster leakage.
2. `cluster_grouped_split` assigns complete leakage clusters with a deterministic greedy objective over total and judgment targets. It must have zero crossing clusters.
3. `source_holdout_split` exhaustively searches whole-source assignments when there are at most 12 sources. It is emitted only if every partition retains all three judgments.

The grouped heuristic is not guaranteed globally optimal. Counts, missing-label/source checks and cluster-crossing validation are stored in `split_validation.json`.

## Checkpoint 2 outputs

Checkpoint 2 creates `dataset_bias_report.md`, `p15_manifest.json`, `p15_run_log.json`, Module A tables, two figures and split validation. Outputs assigned to Modules B–D and the integrated `eda_insights.md` are intentionally deferred.

## Recorded Checkpoint 2 observations

The run at `results/eda/skilltrustbench_v1_0_p15_insights_v1/` completed with 5,520 unique cases, 9 sources and 3 judgments.

- Source association: uncorrected Cramer's V `0.7126439078375877`, chi-square `5606.789186733432` with 16 degrees of freedom, and conditional entropy `0.6016219868960622` bits. Six expected contingency cells are below five and 13 observed source-label cells are zero, so sparse cells must be considered when interpreting the asymptotic statistic.
- Leakage components: 3,031 total, 1,050 non-singleton, 3,539 cases in non-singletons and 999 mixed-judgment components. Exact whole-case fingerprints have no non-singleton groups; normalized root manifests have two duplicate groups involving four cases. Dataset family IDs and accepted near-root edges provide additional, separately reported evidence.
- Split comparison: the random stratified partition crosses 674 non-singleton components and involves 2,513 cases in those crossing components. The cluster-grouped partition crosses zero components. The selected whole-source holdout retains all three judgments in all partitions.
- Source-only diagnostic macro-F1: `0.6103154934706305` for random stratified, `0.608843718170143` for cluster grouped and `0.2943297279580465` for source holdout.

These are OBSERVED descriptive results for the P1 input hashes recorded in `p15_manifest.json`. They do not establish detector accuracy, vulnerability prevalence or causal source effects.

## Checkpoint 3: static security signal validation

The Module B run is stored separately at `results/eda/skilltrustbench_v1_0_p15_security_v1/`; it does not overwrite the Checkpoint 2 directory. It joins findings to files on `(case_id, archive_path)` and to cases on `case_id`. Exactly one file row is required per file key, every finding must join to a file, and finding IDs must be unique.

Matcher-specific eligibility is defined from the P1 implementation:

- Python AST rules: files with `static_analysis_status=python_ast_parsed`.
- Non-Python lexical rules: files with `static_analysis_status=lexical_only`.
- Encoding rules: all decoded files, including documentation and supported code.

API finding rates per 1,000 lines use known `code_lines` from matcher-eligible files. Encoding-rule LOC rates are not applicable because those rules also scan Markdown and other non-code text. Case prevalence is reported with both all-case and matcher-eligible case denominators. Unsupported, missing and zero denominators remain distinct.

OBSERVED for the recorded run:

- All 25,681 P1 static findings join to 37,720 file rows and 5,520 cases. Rule-level and category-level totals reconcile exactly, finding IDs are unique, and P1 reports zero truncated findings.
- Seventeen declared P1 rules were evaluated; `API_PERSISTENCE` has zero observed findings among 2,497 eligible cases.
- Among eligible cases, `API_FILE_WRITE` occurs in 1,454 of 5,137 cases (28.304%), `API_DYNAMIC_CODE` in 1,416 of 5,137 (27.565%), and `API_NETWORK` in 1,010 of 5,137 (19.661%). These are indicators, not confirmed misuse.
- Encoding indicators occur in 1,895 of 5,520 cases (34.330%). `ENC_HIGH_ENTROPY_LINE` occurs in 1,717 cases and `ENC_BASE64_LONG` in 1,351. These heuristics can reflect benign generated, minified, compressed or embedded data.
- The largest rule-level judgment-presence associations are `API_DYNAMIC_CODE` (Cramer's V `0.5795767885555962`), `ENC_BASE64_LONG` (`0.5180407629980784`), `ENC_HIGH_ENTROPY_LINE` (`0.38179098535819994`) and `API_PROCESS_EXEC` (`0.3263537720206821`). Source composition and code size are material confounders, so the output includes source, joint source/judgment and code-size strata.

Checkpoint 3 produces descriptive comparisons only. It does not estimate false-positive rates, train a detector, establish causality or validate runtime behavior.
