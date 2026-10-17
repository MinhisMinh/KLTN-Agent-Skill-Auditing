# SkillTrustBench P1.5 EDA Insights

> Integrated evidence from Checkpoints 2–4. Dataset labels are benchmark annotations; static findings are not verified behavior.

## Insight 1

- **Research question:** RQ-EDA3: Can source identify benchmark judgments?
- **Observation:** Source × judgment Cramér's V is 0.712644 across 5520 cases; 13 cells are zero.
- **Evidence artifact and computation:** `tables/source_label_analysis.csv` and `tables/source_association_statistics.csv`; case-level contingency analysis.
- **Interpretation:** Source carries substantial benchmark-label information and can support shortcut learning.
- **Limitations/confounders:** Association is not causation and may reflect collection or generation policy; sparse cells affect asymptotic inference.
- **Architecture implication:** Exclude source from deployable detection features and report source-stratified evaluation.
- **Confidence/status:** OBSERVED

## Insight 2

- **Research question:** RQ-EDA3: Would case-level random splitting leak related samples?
- **Observation:** 1050 non-singleton connected components contain 3539 cases. The random split crosses 674 components; the grouped split crosses 0.
- **Evidence artifact and computation:** `tables/duplicate_cluster_summary.csv`, `tables/split_manifest.csv`, and `split_validation.json`.
- **Interpretation:** Known duplicate/family/near-duplicate relationships can cross a naive random split.
- **Limitations/confounders:** Components include transitive weak near-duplicate links and do not prove all-pairs equivalence.
- **Architecture implication:** Use cluster-grouped evaluation as the proposed primary protocol and source holdout as a stress test.
- **Confidence/status:** OBSERVED / PROPOSED

## Insight 3

- **Research question:** RQ-EDA2: How prevalent are P1 static API indicators?
- **Observation:** `API_DYNAMIC_CODE` appears in 1416 of 5137 eligible cases (27.565%); `API_NETWORK` appears in 1010 of 5137 (19.661%).
- **Evidence artifact and computation:** `tables/security_signal_analysis.csv`; matcher-eligible case denominators and eligible code-line rates.
- **Interpretation:** Static indicators are common enough to support API/Privilege View experiments.
- **Limitations/confounders:** AST name matching lacks data flow and intent; lexical rules can match comments and strings; prevalence is not vulnerability prevalence.
- **Architecture implication:** Retain evidence spans and matcher type, then validate with ablation and reviewed false-positive samples.
- **Confidence/status:** OBSERVED

## Insight 4

- **Research question:** RQ-EDA2/RQ-EDA4: How much case context exceeds hypothetical budgets?
- **Observation:** Using `unicode_wordpunct_v1`, 1438 of 5520 cases (26.051%) exceed 8,192 proxy tokens; 47 (0.851%) exceed 65,536.
- **Evidence artifact and computation:** `tables/context_budget_analysis.csv`; strict token-count-greater-than-budget computation.
- **Interpretation:** Full-context processing may require selection or chunking for a nontrivial subset.
- **Limitations/confounders:** The tokenizer is an offline lexical proxy and cannot establish model context-window overflow.
- **Architecture implication:** Compare root manifest, selected evidence, and full-case context under an explicitly chosen model tokenizer before model experiments.
- **Confidence/status:** OBSERVED / PROPOSED

## Insight 5

- **Research question:** RQ-EDA2: What is the usable Code AST View coverage?
- **Observation:** Python AST parsing succeeds for 10483 of 10623 `.py` files (98.682%). 1150 cases have no successfully parsed Python file.
- **Evidence artifact and computation:** `tables/parser_coverage.csv`; `.py` file denominator and case ownership joins.
- **Interpretation:** Python AST coverage is high among eligible files but does not cover every case or other languages structurally.
- **Limitations/confounders:** Cases without Python AST coverage can still contain non-Python code analyzed only lexically.
- **Architecture implication:** Treat Code AST View availability explicitly and add language parsers based on extension prevalence and error impact.
- **Confidence/status:** OBSERVED

## Insight 6

- **Research question:** RQ-EDA1: Are review and rationale fields uniformly available?
- **Observation:** `manual_review_required` is available for 899 of 5520 cases; `label_rationale` for 1314.
- **Evidence artifact and computation:** `tables/label_quality.csv`; hash-verified ground-truth case metadata.
- **Interpretation:** Review metadata is conditional and reflects parts of the annotation process.
- **Limitations/confounders:** Availability is not assumed missing at random and the fields may encode post-hoc label information.
- **Architecture implication:** Exclude review metadata from predictor inputs; use it for audit sampling and annotation-quality analysis only.
- **Confidence/status:** OBSERVED

## Boundary

No OWASP ASI01/ASI02 mapping, semantic-capability alignment, source-to-sink analysis, detector performance, runtime behavior, or causal effect is claimed by P1.5.
