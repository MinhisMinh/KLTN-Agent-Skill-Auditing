# MG4 Risk-Edge Annotation and Evaluation Methodology

**Date:** 2026-10-20  
**Status:** Implemented annotation/evaluation infrastructure; no real edge annotations or gold-standard dataset currently exist.

## Research objective and boundary

MG4 turns validated MG3 candidates into a reproducible human-review workflow. Candidate generation, evidence review, edge-level annotation, adjudication, leakage-aware partitioning, and evaluation remain separate stages. MG4 does not train a GNN and never derives edge labels from SkillTrustBench case judgments, risk labels, attack patterns, sources, or label rationales.

An MG3 candidate is a hypothesis supported by static evidence. It is not a positive edge label. A malicious case can contain benign edges; a normal case can contain authorized security-sensitive operations; a policy conflict does not establish malicious intent; and missing runtime confirmation does not falsify a static relationship.

## Versioned annotation contract

`mg4_annotation_v1` records four independent verdicts:

- Evidence validity: `VALID`, `INVALID`, or `INSUFFICIENT_EVIDENCE`.
- Relationship: `SUPPORTED`, `NOT_SUPPORTED`, or `UNRESOLVED`.
- Policy: `PERMITTED`, `PROHIBITED`, `POTENTIALLY_PROHIBITED`, `UNRESOLVED`, or `NOT_APPLICABLE`.
- Risk: `CONFIRMED_RISK`, `BENIGN_OR_AUTHORIZED`, or `UNCERTAIN`.

Every row also binds a deterministic annotation ID, candidate/case/type, schema version, reviewer pseudonym, ISO timestamp, review round, optional notes, selected evidence IDs, exact MG3 candidate-artifact hash, and status. Drafts are preserved but do not participate in adjudication.

The queue contains operation endpoints, source/sink spans, inference method, provenance, policy state/rules, uncertainty, and normalized evidence references. It intentionally contains no raw source snippets. A reviewer may inspect the locally provenance-linked evidence where authorized.

## Review and adjudication workflow

1. Freeze and validate the MG3 artifacts.
2. Generate a deterministic queue and blank template.
3. Reviewer A completes round 1 independently.
4. Reviewer B completes round 2 independently without receiving A's verdict.
5. When all four verdicts match, the candidate is `CONSENSUS`.
6. When they differ, a round 3-or-higher `FINAL_ADJUDICATION` row may resolve the candidate. Without it the result is `UNRESOLVED_DISAGREEMENT`.
7. A candidate with one completed reviewer remains `SINGLE_REVIEW`, not consensus ground truth.

Original reviewer rows are immutable inputs to a separate adjudication artifact. Validation rejects duplicate annotation IDs, duplicate candidate/reviewer/round records, repeated reviewers in independent slots, duplicate final adjudications, unknown candidates, unsupported verdicts, malformed or out-of-candidate evidence references, schema mismatches, invalid rounds/timestamps, and stale source hashes. It reports conflicts and the number of queue candidates without completed review.

## Sampling

`prepare-mg4` supports deterministic random or round-robin stratified sampling with a fixed seed. The v1 stratum combines candidate category, analysis status, evidence completeness, policy assessment, and a case-size proxy bucket. The size proxy is `operation_count + flow_count + policy_assessment_count` from MG3 coverage (`<10`, `10–49`, or `>=50`); it is a workload/coverage variable, not a predictor feature.

Optional family-aware ordering uses only `case_id`, `leakage_cluster_id`, and `cluster_grouped_split` projected from the P1.5 split manifest. It spreads selections across leakage groups but does not use family identity to decide labels. The sampling manifest records seed, mode, requested/actual size, population and sample stratum distributions, and sample-minus-population fractions. Round-robin stratification deliberately retains ambiguous and incomplete strata when present rather than selecting only high-confidence candidates.

## Agreement

For candidates with exactly two completed independent reviews, MG4 reports raw agreement, Cohen's kappa, and disagreement counts separately for evidence, relationship, policy, and risk verdicts. Kappa is `null` when undefined. With no reviewer pairs, the artifact says `insufficient_independent_reviews`; it does not manufacture a score. The evaluation also reports unresolved-adjudication rate.

## Binary mapping and verified negatives

The full multidimensional annotation remains authoritative. `mg4_adjudication_v1` derives an optional binary target only when:

- status is `CONSENSUS` or explicitly `ADJUDICATED`;
- evidence is `VALID`;
- the relationship is `SUPPORTED`; and
- risk is `CONFIRMED_RISK` (positive) or `BENIGN_OR_AUTHORIZED` (verified negative).

Single reviews, unresolved disagreements, invalid/insufficient evidence, unsupported/unresolved relationships, and `UNCERTAIN` risk are excluded. Unannotated candidates and absent graph pairs are unlabeled, never negatives. Cross-Skill negative sampling is prohibited unless a later task definition explicitly justifies it. Any future link-prediction sampler must draw negatives only from reviewed `BENIGN_OR_AUTHORIZED` edges, keep unknown pairs separate, operate within the intended case graph, and preserve grouped partitions.

## Leakage-aware dataset preparation

Dataset export reuses the existing P1.5 `cluster_grouped_split`; it does not optimize or replace it for class balance. Validation rejects a leakage group assigned to more than one partition and requires every exported case to have exactly one partition. All candidates for a case inherit that partition.

Family/group IDs are partition metadata only and are not exported as model features. Candidate/case IDs are join keys, not predictors. Review notes, reviewer/adjudicator identity, benchmark judgments, attack patterns, risk labels, source metadata, and family identifiers are excluded. Validation/test labels must not be used to tune MG3 candidate rules; a future experiment must freeze rules and feature allowlists before inspecting held-out outcomes.

## Evaluation validity

A candidate-only review set can estimate candidate precision among binary-eligible reviewed candidates. MG4 reports reviewed counts, coverage, evidence-validity rate, exclusion/uncertainty rate, unresolved-adjudication rate, per-category precision, the candidate-review portion of a confusion matrix, and a deterministic bootstrap precision interval when at least two eligible labels exist. For stratified or family-aware samples, the unweighted interval is descriptive; survey-weighted inference is a future extension.

Recall and F1 remain `null` with status `not_estimable_candidate_only_review`. They become available only when the command receives a separately reviewed reference file declared complete that includes positive operation pairs not proposed by MG3. Per-category recall/F1 follow the same gate. The reference path and hash are recorded; completeness and independence remain research-governance assertions that must be documented and audited.

True negatives are not established by candidate review, so the confusion matrix keeps that cell `null`. A complete reference permits counting missed positive pairs but does not turn absent pairs into negatives.

## Artifacts and commands

Queue preparation writes compact CSV/JSON artifacts: annotation queue/template/schema, sampling manifest, validation summary, label-free dataset/evaluation placeholders, and a hashed MG4 manifest. It does not copy MG1 tables. Adjudication writes Parquet only after nonempty real annotations pass validation. Evaluation and binary dataset export use separate output directories.

```powershell
python -m auditor.graph prepare-mg4 `
  --mg3-dir results/graph/mg3_pilot_002 `
  --output-dir results/graph/mg4_pilot_001 `
  --sample-size 19 --seed 42 --sampling-mode stratified `
  --split-manifest results/eda/skilltrustbench_v1_0_p15_insights_v1/tables/split_manifest.csv `
  --family-aware

python -m auditor.graph validate-mg4 `
  --mg4-dir results/graph/mg4_pilot_001 `
  --mg3-dir results/graph/mg3_pilot_002 `
  --mg2-integration-dir results/graph/mg2_integration_pilot_001
```

The remaining commands are `adjudicate-mg4`, `evaluate-mg4`, and `export-mg4-dataset`. They must not be run on fabricated benchmark labels. Synthetic annotations are confined to tests.

## OBSERVED pilot preparation

`results/graph/mg4_pilot_001/` was generated from the validated 19-candidate MG3 pilot with seed 42, stratified mode, family-aware ordering, and the frozen P1.5 grouped split. The queue contains all 19 candidates from six cases: 7 candidates inherit `train`, 12 inherit `test`, and none inherit `validation`. This imbalance is preserved rather than replacing the approved split.

All 19 candidates are `UNRESOLVED_HIGH_IMPACT_OPERATION` with `UNRESOLVED` analysis, an unresolved policy state, and `PARTIAL_SPAN` evidence. The size proxy yields 11 small and 8 medium candidates; no large case is present. Because the sample equals the pilot population, sample-minus-population fractions are zero. These are queue-composition observations, not annotation quality or detector performance.

The pilot has zero real annotations, zero adjudicated labels, and zero binary-eligible labels. Precision, recall, F1, confidence intervals, evidence-validity rate, agreement, and confusion-matrix performance are therefore unavailable. The placeholder evaluation correctly reports candidate-only recall as not estimable and does not create a dataset.

## Reproducibility and safety

All sampling and IDs are deterministic for fixed inputs, seed, and schema. Manifests record source/output hashes, counts, versions, timestamps, and environment. Validators regenerate sampling, queues, adjudications, metrics, and edge datasets and reject stale artifacts. Benchmark packages are treated as untrusted data and are never imported or executed. No source is sent to an external model.

## Limitations and requirements before GNN training

MG4 infrastructure does not itself create annotations. A gold-standard claim remains blocked until at least two independent reviewers annotate an approved, representative queue and disagreements are adjudicated. Reviewer training, a written codebook with pilot calibration, sampling weights, audit of reference-set completeness, class balance under the frozen grouped split, and licensing/redistribution approval remain TBD.

Before GNN training, researchers must additionally freeze the eligible annotation subset, feature allowlist, grouped partitions, negative-sampling protocol, MG3 rules, baselines, ablations, random seeds, runtime/cost logging, and held-out evaluation plan. No current artifact authorizes a performance claim.
