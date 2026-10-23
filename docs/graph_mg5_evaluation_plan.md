# MG5 Leakage-Safe Evaluation Plan

**Date:** 2026-10-20  
**Status:** Implemented protocol; execution pending eligible adjudicated MG4 labels.

## Eligibility gate

Evaluation begins only after `export-mg4-dataset` produces a validated `mg4_edge_dataset_v1`. Report binary-eligible positive and verified-negative counts by frozen partition and candidate category. Do not continue to supervised fitting when train is empty or single-class, or when validation/test are empty. Do not replace the grouped split with row-level random sampling.

## Frozen evaluation protocol

1. Freeze MG3/MG5 hashes, feature allowlist, rules, seed, and P1.5 grouped split.
2. Fit vectorization, missing handling, and models on train only.
3. Use validation only for any predeclared model selection; v1 uses fixed hyperparameters and threshold 0.5.
4. Evaluate test once after the configuration is frozen.
5. Report rule and model results on identical eligible rows, including abstention.
6. Preserve per-category and evidence-strength strata and case-grouped bootstrap intervals.

## Metrics and validity

Classification recall is the fraction of confirmed-risk labels recovered among binary-eligible reviewed MG3 candidates. It is distinct from MG3 candidate-generation recall. The latter requires an independently reviewed universe containing non-candidates and stays null otherwise.

Report undefined AUC, balanced accuracy, macro-F1, precision, or recall as null with its mathematical reason. Never replace undefined values with zero. Report supports and class balance next to every aggregate.

Metrics remain conditional on MG4 selection unless inclusion probabilities support a defensible estimator. The sampling manifest hash and reviewed-versus-unreviewed distributions must accompany results. A full-queue export alone does not imply completed review.

## Ablation matrix

Run logistic regression and random forest for candidate-type-only, operation-only, dataflow-only, policy-only, operation+dataflow, operation+dataflow+uncertainty, and full static features. Mark policy-only not applicable unless a trusted policy was independently supplied. Compare against R0–R5, but do not interpret feature importance or ablation gains causally.

## Required reporting before MG6

- Exact eligible supports by partition/class/category.
- Sampling and leakage audit, including zero crossing groups.
- Rule applicability, coverage, abstention, and metrics.
- Model versions, preprocessing fit scope, seeds, parameters, threshold, runtime, and resource use.
- Per-category/evidence metrics and grouped intervals.
- Failed/not-applicable ablations and reasons.
- Candidate-generation recall status.
- MG6 contract hash and exact MG5 baseline table used for comparison.

MG6 must not begin comparative claims until MG5 has an eligible held-out test result under this frozen protocol.
