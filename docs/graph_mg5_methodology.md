# MG5 Risk-Edge Prediction Baseline Methodology

**Date:** 2026-10-20  
**Status:** Label-free features, deterministic rules, supervised gate, optional classical models, evaluation, ablations, and MG6 interface implemented. Real supervised evaluation is blocked by absent MG4 edge labels.

## Scope

MG5 predicts whether an MG3-proposed candidate relation is a confirmed risk. It is candidate-level binary classification, not Skill classification, open-world link prediction, candidate-generation recall estimation, or a GNN. Only validated `mg4_edge_dataset_v1` labels may supervise it.

MG3 candidate existence, candidate type, `SUPPORTED` analysis, and high-impact operations remain static evidence—not positive labels. Unannotated pairs remain unlabeled. Verified negatives must come from MG4 consensus/adjudication with valid evidence, a supported relationship, and `BENIGN_OR_AUTHORIZED` risk.

## MG5A: feature contract

`mg5_candidate_features_v1` contains one row per MG3 candidate. Candidate/case/source/target IDs and `feature_lineage` are retained only for joins and auditing. The 33 predictive fields are frozen in `FEATURE_ALLOWLIST` and grouped as follows:

- Taxonomy: candidate type.
- Candidate evidence: MG3 analysis status, evidence strength, provenance, evidence completeness/count, and span availability.
- Operation: source/sink operation type, API-resolution status, and operation-analysis status.
- Dataflow: MG2B flow status/kind, matching-flow count, static path length, and flow availability.
- Policy: pre-review assessment/target state, policy-rule count, and whether an independently supplied trusted policy was actually bound.
- Uncertainty: canonical uncertainty flags and count.
- Case context: pre-label MG2 operation/flow/policy/candidate and upstream coverage counts.

Arrow null remains distinct from observed zero. Model preprocessing turns categorical null into an explicit category and adds missing indicators for numeric values. Dynamic confidence probabilities are not invented.

Excluded predictors include all identifiers, partitions, leakage groups, source/family metadata, SkillTrustBench judgments/risk/attack fields, reviewer/adjudicator data, notes, annotations, verdicts, targets, and verified-negative state. The case-level counts are potentially shortcut-prone structural frequencies and therefore require ablation; they are not causal security evidence.

Feature lineage records the exact MG3 candidate/evidence and MG2 operation/flow/assessment IDs. Validators rehash and regenerate features from the validated MG2/MG3 sources. MG1 is referenced through upstream provenance and is not copied.

## MG5B: deterministic rules

- R0 Candidate-Only: predict positive for every eligible candidate; no abstention. This measures the weak candidate-existence baseline only.
- R1 Static Flow: predict positive only for `STATICALLY_SUPPORTED` MG2B flow; abstain on possible/unresolved/missing flow evidence.
- R2 High-Impact Operation: predict positive for a resolved high-impact sink with a sink span; otherwise abstain. Its expected authorization false-positive risk is explicit when policy is unavailable.
- R3 Policy-Aware: with trusted policy only, prohibited is positive and permitted/not-applicable is negative; potential/unresolved states abstain. Without trusted policy it is not applicable.
- R4 Evidence Fusion: resolved trusted policy takes precedence; otherwise a supported flow with resolved endpoints predicts positive; unresolved evidence abstains.
- R5 Candidate-Type-Only: flow/policy categories predict positive and unresolved-operation categories abstain. This is a taxonomy-shortcut diagnostic.

Rules have no probabilistic interpretation and are never tuned on test outcomes. The label-free artifact reports only applicability and decision coverage—not accuracy.

## MG5C: classical models

The optional `ml` dependency provides scikit-learn. When installed, MG5 uses:

- regularized logistic regression (`C=1`, balanced class weights, `liblinear`, threshold 0.5);
- random forest (200 trees, balanced class weights, square-root feature sampling, one job, threshold 0.5).

`DictVectorizer` and all missing/categorical handling are fitted on train only. Fixed seeds control supported randomness. Training requires both target classes in train plus nonempty validation and test partitions. Missing scikit-learn, an empty train set, or one train class produces an explicit non-trained status. Model pickle files are local trusted artifacts and should never be loaded from an untrusted source.

## MG5D: split, sampling, and evaluation

MG5 projects only `case_id`, `leakage_cluster_id`, and `cluster_grouped_split` from the frozen P1.5 manifest. It rejects crossing leakage groups and any MG4 partition disagreement. Row-level random fallback is prohibited.

The dataset audit hashes the MG4 sampling manifest, separates annotation-queue coverage from binary-eligible reviewed coverage, and compares candidate type, uncertainty, and evidence completeness for eligible versus unreviewed/ineligible candidates. Without known selection probabilities, metrics are unweighted and explicitly conditional on the reviewed eligible sample.

Classification evaluation reports precision, reviewed-candidate classification recall, F1, macro-F1, balanced accuracy, confusion matrix, PR-AUC/ROC-AUC when defined, support, per-category/evidence-strength metrics, coverage, abstention, and case-grouped bootstrap intervals. Undefined metrics are null with reasons. Candidate-generation recall remains null unless a separate independent reference universe exists.

Feature ablations are candidate-type-only, operation-only, dataflow-only, policy-only, operation+dataflow, operation+dataflow+uncertainty, and full static features. An unavailable view is reported as not applicable. Feature importance is not treated as causal security evidence.

## MG5E: MG6 interface

`mg6_candidate_feature_interface_v1` binds the feature-table hash/schema, candidate/case join keys, predictor allowlist, identifier exclusions, and label separation. It contains no labels and performs no GNN training. MG6 must join only a separately validated MG4 edge dataset and preserve grouped partitions.

## Commands

```powershell
python -m auditor.graph build-mg5-features `
  --mg3-dir results/graph/mg3_full_v1 `
  --mg2-integration-dir results/graph/mg2_integration_full_v1 `
  --output-dir results/graph/mg5_features_full_v1

python -m auditor.graph train-mg5 `
  --features-dir results/graph/mg5_features_full_v1 `
  --mg4-dataset-dir results/graph/mg4_full_v1 `
  --split-manifest results/eda/skilltrustbench_v1_0_p15_insights_v1/tables/split_manifest.csv `
  --output-dir results/graph/mg5_baselines_full_v2 `
  --seed 42

python -m auditor.graph validate-mg5 `
  --mg5-dir results/graph/mg5_baselines_full_v2
```

`mg4_full_v1` is currently a queue rather than an edge dataset, so the second command intentionally writes only an insufficient-ground-truth gate report.

## OBSERVED full label-free run

For the hashes in `mg5_features_full_v1`, 6,858 rows cover 3,013 candidate-bearing cases. Candidate/evidence distributions exactly reproduce MG3: 6,748 unresolved high-impact, 108 generic source-to-sink, and 2 input-to-process candidates; 6,748 unresolved, 107 partial, and 3 supported; 6,748 unresolved-context, 107 partial-static, and 3 statically-supported. There are 110 complete source/sink-span and static-flow rows; 6,748 have partial spans and no source-operation/flow fields.

No trusted policy is bound. R3 is therefore not applicable for all 6,858 rows. Label-free rule coverage is: R0 100%; R1 3/6,858; R2 100% with its authorization false-positive warning; R4 3/6,858; and R5 110/6,858. These counts are rule decisions, not risk detections or accuracy.

The builder-recorded extraction phase, including its initial full-chain source validation but excluding the final post-write validator, took 268.401 seconds and peaked at 230,816,684 Python-tracked bytes; native PyArrow memory is excluded. The Parquet feature table is 2,001,550 bytes.

MG4 currently supplies zero real annotations and zero eligible labels in every partition. `mg5_baselines_full_v2` records `insufficient_ground_truth`; no prediction, metric, ablation-success, or model artifact was generated. The validated gate, including full feature-lineage validation, took 259.162 seconds and peaked at 230,827,362 Python-tracked bytes. Scikit-learn is also not installed, but missing ground truth is the primary scientific blocker.

## Limitations

The features inherit MG2's Python-only, static, intraprocedural limitations. Structural counts can encode corpus/template patterns. Candidate-heavy cases dominate the label-free population. No current output supports population-wide precision, candidate-generation recall, risk-detection performance, GNN comparison, or causal feature claims.
