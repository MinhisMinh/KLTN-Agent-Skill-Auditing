"""Versioned contracts for MG4 review, adjudication, and evaluation."""
from __future__ import annotations

from enum import Enum

import pyarrow as pa


MG4_ANNOTATION_SCHEMA_VERSION = "mg4_annotation_v1"
MG4_ADJUDICATION_SCHEMA_VERSION = "mg4_adjudication_v1"
MG4_EDGE_DATASET_SCHEMA_VERSION = "mg4_edge_dataset_v1"
MG4_EVALUATION_SCHEMA_VERSION = "mg4_evaluation_v1"
MG4_TOOL_VERSION = "0.1.0"


class EvidenceValidity(str, Enum):
    VALID = "VALID"
    INVALID = "INVALID"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class RelationshipVerdict(str, Enum):
    SUPPORTED = "SUPPORTED"
    NOT_SUPPORTED = "NOT_SUPPORTED"
    UNRESOLVED = "UNRESOLVED"


class PolicyVerdict(str, Enum):
    PERMITTED = "PERMITTED"
    PROHIBITED = "PROHIBITED"
    POTENTIALLY_PROHIBITED = "POTENTIALLY_PROHIBITED"
    UNRESOLVED = "UNRESOLVED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class RiskVerdict(str, Enum):
    CONFIRMED_RISK = "CONFIRMED_RISK"
    BENIGN_OR_AUTHORIZED = "BENIGN_OR_AUTHORIZED"
    UNCERTAIN = "UNCERTAIN"


class AnnotationStatus(str, Enum):
    DRAFT = "DRAFT"
    COMPLETED = "COMPLETED"
    FINAL_ADJUDICATION = "FINAL_ADJUDICATION"


class AdjudicationStatus(str, Enum):
    CONSENSUS = "CONSENSUS"
    ADJUDICATED = "ADJUDICATED"
    SINGLE_REVIEW = "SINGLE_REVIEW"
    UNRESOLVED_DISAGREEMENT = "UNRESOLVED_DISAGREEMENT"


ANNOTATION_SCHEMA = pa.schema(
    [
        pa.field("annotation_id", pa.string(), nullable=False),
        pa.field("candidate_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("candidate_type", pa.string(), nullable=False),
        pa.field("annotation_schema_version", pa.string(), nullable=False),
        pa.field("evidence_validity", pa.string(), nullable=False),
        pa.field("relationship_verdict", pa.string(), nullable=False),
        pa.field("policy_verdict", pa.string(), nullable=False),
        pa.field("risk_verdict", pa.string(), nullable=False),
        pa.field("reviewer_id", pa.string(), nullable=False),
        pa.field("review_timestamp", pa.string(), nullable=False),
        pa.field("review_round", pa.int64(), nullable=False),
        pa.field("review_notes", pa.string()),
        pa.field("supporting_evidence_ids", pa.string(), nullable=False),
        pa.field("source_artifact_hash", pa.string(), nullable=False),
        pa.field("annotation_status", pa.string(), nullable=False),
    ]
)


ADJUDICATED_SCHEMA = pa.schema(
    [
        pa.field("adjudication_id", pa.string(), nullable=False),
        pa.field("candidate_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("candidate_type", pa.string(), nullable=False),
        pa.field("evidence_validity", pa.string()),
        pa.field("relationship_verdict", pa.string()),
        pa.field("policy_verdict", pa.string()),
        pa.field("risk_verdict", pa.string()),
        pa.field("contributing_annotation_ids", pa.string(), nullable=False),
        pa.field("adjudicator_id", pa.string()),
        pa.field("adjudication_timestamp", pa.string()),
        pa.field("adjudication_status", pa.string(), nullable=False),
        pa.field("binary_target", pa.int8()),
        pa.field("binary_exclusion_reason", pa.string()),
        pa.field("verified_negative", pa.bool_(), nullable=False),
        pa.field("source_artifact_hash", pa.string(), nullable=False),
        pa.field("schema_version", pa.string(), nullable=False),
    ]
)


EDGE_DATASET_SCHEMA = pa.schema(
    [
        pa.field("candidate_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("candidate_type", pa.string(), nullable=False),
        pa.field("analysis_status", pa.string(), nullable=False),
        pa.field("evidence_strength", pa.string(), nullable=False),
        pa.field("partition", pa.string(), nullable=False),
        pa.field("binary_target", pa.int8(), nullable=False),
        pa.field("verified_negative", pa.bool_(), nullable=False),
        pa.field("label_basis", pa.string(), nullable=False),
        pa.field("schema_version", pa.string(), nullable=False),
    ]
)


ANNOTATION_FIELDS = tuple(field.name for field in ANNOTATION_SCHEMA)

QUEUE_COLUMNS = (
    "queue_position",
    "candidate_id",
    "case_id",
    "candidate_type",
    "source_entity_id",
    "target_entity_id",
    "analysis_status",
    "evidence_strength",
    "inference_method",
    "provenance_level",
    "source_spans",
    "sink_spans",
    "uncertainty_reasons",
    "policy_rule_refs",
    "policy_assessment",
    "supporting_evidence_ids",
    "evidence_summary",
    "evidence_completeness",
    "case_graph_size_proxy",
    "graph_size_bucket",
    "sampling_stratum",
    "leakage_group_id",
    "partition",
    "source_artifact_hash",
)


EVALUATION_BY_CATEGORY_COLUMNS = (
    "candidate_type",
    "population_candidate_count",
    "reviewed_candidate_count",
    "binary_eligible_count",
    "confirmed_risk_count",
    "benign_or_authorized_count",
    "uncertain_or_excluded_count",
    "precision",
    "recall",
    "f1",
    "recall_status",
)
