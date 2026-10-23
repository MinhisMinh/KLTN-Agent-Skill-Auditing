"""Versioned contracts for MG5 non-GNN candidate-risk baselines."""
from __future__ import annotations

import pyarrow as pa


MG5_FEATURE_SCHEMA_VERSION = "mg5_candidate_features_v1"
MG5_PREDICTION_SCHEMA_VERSION = "mg5_baseline_predictions_v1"
MG5_EVALUATION_SCHEMA_VERSION = "mg5_baseline_evaluation_v1"
MG5_MG6_INTERFACE_VERSION = "mg6_candidate_feature_interface_v1"
MG5_TOOL_VERSION = "0.1.0"


CANDIDATE_FEATURE_SCHEMA = pa.schema(
    [
        # Audit/join columns. They are explicitly excluded from predictors.
        pa.field("candidate_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("source_entity_id", pa.string(), nullable=False),
        pa.field("target_entity_id", pa.string(), nullable=False),
        # Pre-adjudication predictive features.
        pa.field("candidate_type", pa.string(), nullable=False),
        pa.field("analysis_status", pa.string(), nullable=False),
        pa.field("evidence_strength", pa.string(), nullable=False),
        pa.field("provenance_level", pa.string(), nullable=False),
        pa.field("source_operation_type", pa.string()),
        pa.field("sink_operation_type", pa.string()),
        pa.field("source_resolution_status", pa.string()),
        pa.field("sink_resolution_status", pa.string()),
        pa.field("source_operation_analysis_status", pa.string()),
        pa.field("sink_operation_analysis_status", pa.string()),
        pa.field("flow_status", pa.string()),
        pa.field("flow_kind", pa.string()),
        pa.field("policy_assessment", pa.string()),
        pa.field("policy_target_status", pa.string()),
        pa.field("evidence_completeness", pa.string(), nullable=False),
        pa.field("uncertainty_flags", pa.string(), nullable=False),
        pa.field("supporting_evidence_count", pa.int64(), nullable=False),
        pa.field("matching_flow_count", pa.int64(), nullable=False),
        pa.field("static_evidence_path_length", pa.int64()),
        pa.field("uncertainty_count", pa.int64(), nullable=False),
        pa.field("policy_rule_count", pa.int64(), nullable=False),
        pa.field("source_span_present", pa.bool_(), nullable=False),
        pa.field("sink_span_present", pa.bool_(), nullable=False),
        pa.field("complete_source_sink_spans", pa.bool_(), nullable=False),
        pa.field("has_static_flow", pa.bool_(), nullable=False),
        pa.field("trusted_policy_available", pa.bool_(), nullable=False),
        pa.field("case_operation_count", pa.int64()),
        pa.field("case_flow_count", pa.int64()),
        pa.field("case_policy_assessment_count", pa.int64()),
        pa.field("case_candidate_count", pa.int64()),
        pa.field("upstream_unsupported_construct_count", pa.int64()),
        pa.field("upstream_budget_exceeded_file_count", pa.int64()),
        pa.field("upstream_not_observed_scope_count", pa.int64()),
        # Lineage is audit metadata, never a predictor.
        pa.field("feature_lineage", pa.string(), nullable=False),
        pa.field("feature_schema_version", pa.string(), nullable=False),
    ]
)


FEATURE_GROUPS: dict[str, tuple[str, ...]] = {
    "taxonomy": ("candidate_type",),
    "candidate_evidence": (
        "analysis_status", "evidence_strength", "provenance_level",
        "evidence_completeness", "supporting_evidence_count",
        "source_span_present", "sink_span_present", "complete_source_sink_spans",
    ),
    "operation": (
        "source_operation_type", "sink_operation_type",
        "source_resolution_status", "sink_resolution_status",
        "source_operation_analysis_status", "sink_operation_analysis_status",
    ),
    "dataflow": (
        "flow_status", "flow_kind", "matching_flow_count",
        "static_evidence_path_length", "has_static_flow",
    ),
    "policy": (
        "policy_assessment", "policy_target_status", "policy_rule_count",
        "trusted_policy_available",
    ),
    "uncertainty": ("uncertainty_flags", "uncertainty_count"),
    "case_context": (
        "case_operation_count", "case_flow_count", "case_policy_assessment_count",
        "case_candidate_count", "upstream_unsupported_construct_count",
        "upstream_budget_exceeded_file_count", "upstream_not_observed_scope_count",
    ),
}

FEATURE_ALLOWLIST = tuple(
    name for group in FEATURE_GROUPS.values() for name in group
)

IDENTIFIER_COLUMNS = (
    "candidate_id", "case_id", "source_entity_id", "target_entity_id"
)

NON_PREDICTIVE_COLUMNS = IDENTIFIER_COLUMNS + (
    "feature_lineage", "feature_schema_version"
)

FORBIDDEN_PREDICTOR_NAMES = frozenset(
    {
        "judgment", "risk_labels", "attack_pattern", "source", "family_id",
        "leakage_cluster_id", "partition", "candidate_id", "case_id",
        "source_entity_id", "target_entity_id", "reviewer_id", "review_notes",
        "review_timestamp", "annotation_id", "annotation_status",
        "adjudicator_id", "adjudication_status", "binary_target",
        "risk_verdict", "policy_verdict", "relationship_verdict",
        "evidence_validity", "verified_negative",
    }
)


ABLATION_FEATURES: dict[str, tuple[str, ...]] = {
    "candidate_type_only": FEATURE_GROUPS["taxonomy"],
    "operation_only": FEATURE_GROUPS["operation"],
    "dataflow_only": FEATURE_GROUPS["dataflow"],
    "policy_only": FEATURE_GROUPS["policy"],
    "operation_dataflow": FEATURE_GROUPS["operation"] + FEATURE_GROUPS["dataflow"],
    "operation_dataflow_uncertainty": (
        FEATURE_GROUPS["operation"] + FEATURE_GROUPS["dataflow"]
        + FEATURE_GROUPS["uncertainty"]
    ),
    "full_allowed_static": FEATURE_ALLOWLIST,
}


BASELINE_PREDICTION_SCHEMA = pa.schema(
    [
        pa.field("candidate_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("candidate_type", pa.string(), nullable=False),
        pa.field("evidence_strength", pa.string(), nullable=False),
        pa.field("partition", pa.string(), nullable=False),
        pa.field("binary_target", pa.int8(), nullable=False),
        pa.field("baseline_name", pa.string(), nullable=False),
        pa.field("ablation_name", pa.string()),
        pa.field("predicted_label", pa.int8()),
        pa.field("predicted_probability", pa.float64()),
        pa.field("abstained", pa.bool_(), nullable=False),
        pa.field("applicability", pa.string(), nullable=False),
        pa.field("decision_reason", pa.string(), nullable=False),
        pa.field("schema_version", pa.string(), nullable=False),
    ]
)


METRICS_BY_GROUP_COLUMNS = (
    "baseline_name", "ablation_name", "partition", "group_kind", "group_value",
    "support", "positive_support", "negative_support", "coverage", "abstention_rate",
    "precision", "recall", "f1", "macro_f1", "balanced_accuracy", "pr_auc", "roc_auc",
)


ABLATION_METRICS_COLUMNS = (
    "model_name", "ablation_name", "status", "reason", "feature_count",
    "train_support", "validation_support", "test_support", "test_precision",
    "test_recall", "test_f1", "test_macro_f1", "test_balanced_accuracy",
    "test_pr_auc", "test_roc_auc",
)
