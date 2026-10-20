"""Versioned contracts for evidence-grounded MG3 risk-edge candidates."""
from __future__ import annotations

from enum import Enum

import pyarrow as pa


MG3_SCHEMA_VERSION = "mg3_risk_candidates_v1"
MG3_TOOL_VERSION = "0.1.0"
MG3_INFERENCE_VERSION = "mg3_transparent_rules_v1"


class CandidateType(str, Enum):
    SOURCE_TO_SINK_CANDIDATE = "SOURCE_TO_SINK_CANDIDATE"
    SENSITIVE_READ_TO_NETWORK_CANDIDATE = "SENSITIVE_READ_TO_NETWORK_CANDIDATE"
    INPUT_TO_PROCESS_EXEC_CANDIDATE = "INPUT_TO_PROCESS_EXEC_CANDIDATE"
    INPUT_TO_DYNAMIC_EXEC_CANDIDATE = "INPUT_TO_DYNAMIC_EXEC_CANDIDATE"
    POLICY_CONFLICT_CANDIDATE = "POLICY_CONFLICT_CANDIDATE"
    UNRESOLVED_HIGH_IMPACT_OPERATION = "UNRESOLVED_HIGH_IMPACT_OPERATION"


class CandidateAnalysisStatus(str, Enum):
    SUPPORTED = "SUPPORTED"
    PARTIAL = "PARTIAL"
    UNRESOLVED = "UNRESOLVED"


class CandidateStatus(str, Enum):
    UNREVIEWED = "UNREVIEWED"


class EvidenceStrength(str, Enum):
    STATICALLY_SUPPORTED = "STATICALLY_SUPPORTED"
    PARTIAL_STATIC = "PARTIAL_STATIC"
    POLICY_SUPPORTED = "POLICY_SUPPORTED"
    PARTIAL_POLICY = "PARTIAL_POLICY"
    UNRESOLVED_CONTEXT = "UNRESOLVED_CONTEXT"


class CandidateProvenance(str, Enum):
    STATIC_DATAFLOW_CANDIDATE = "static_dataflow_candidate"
    POLICY_ASSESSMENT_CANDIDATE = "policy_assessment_candidate"
    STATIC_OPERATION_CANDIDATE = "static_operation_candidate"


class EvidenceKind(str, Enum):
    SOURCE_OPERATION = "SOURCE_OPERATION"
    SINK_OPERATION = "SINK_OPERATION"
    STATIC_DATAFLOW = "STATIC_DATAFLOW"
    POLICY_ASSESSMENT = "POLICY_ASSESSMENT"
    ASSESSED_OPERATION = "ASSESSED_OPERATION"
    AST_CALLSITE = "AST_CALLSITE"
    HIGH_IMPACT_OPERATION = "HIGH_IMPACT_OPERATION"


CANDIDATE_SCHEMA = pa.schema(
    [
        pa.field("candidate_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("candidate_type", pa.string(), nullable=False),
        pa.field("source_entity_id", pa.string(), nullable=False),
        pa.field("target_entity_id", pa.string(), nullable=False),
        pa.field("supporting_evidence_ids", pa.string(), nullable=False),
        pa.field("source_spans", pa.string(), nullable=False),
        pa.field("sink_spans", pa.string(), nullable=False),
        pa.field("inference_method", pa.string(), nullable=False),
        pa.field("provenance_level", pa.string(), nullable=False),
        pa.field("analysis_status", pa.string(), nullable=False),
        pa.field("evidence_strength", pa.string(), nullable=False),
        pa.field("uncertainty_reasons", pa.string(), nullable=False),
        pa.field("policy_rule_id", pa.string()),
        pa.field("policy_rule_refs", pa.string(), nullable=False),
        pa.field("policy_assessment", pa.string()),
        pa.field("candidate_status", pa.string(), nullable=False),
        pa.field("schema_version", pa.string(), nullable=False),
    ]
)


CANDIDATE_EVIDENCE_SCHEMA = pa.schema(
    [
        pa.field("evidence_id", pa.string(), nullable=False),
        pa.field("candidate_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("evidence_kind", pa.string(), nullable=False),
        pa.field("entity_id", pa.string(), nullable=False),
        pa.field("evidence_ref", pa.string(), nullable=False),
        pa.field("relative_path", pa.string()),
        pa.field("line_start", pa.int64()),
        pa.field("line_end", pa.int64()),
        pa.field("column_start", pa.int64()),
        pa.field("column_end", pa.int64()),
        pa.field("provenance_level", pa.string(), nullable=False),
        pa.field("analysis_status", pa.string(), nullable=False),
        pa.field("schema_version", pa.string(), nullable=False),
    ]
)


CANDIDATE_COVERAGE_COLUMNS = (
    "case_id",
    "operation_count",
    "flow_count",
    "policy_assessment_count",
    "policy_unavailable_operation_count",
    "unsupported_operation_type_count",
    "unsupported_flow_status_count",
    "missing_flow_endpoint_count",
    "missing_assessment_operation_count",
    "upstream_unsupported_construct_count",
    "upstream_budget_exceeded_file_count",
    "upstream_not_observed_scope_count",
    "candidate_count",
    "source_to_sink_candidate_count",
    "sensitive_read_to_network_candidate_count",
    "input_to_process_exec_candidate_count",
    "input_to_dynamic_exec_candidate_count",
    "policy_conflict_candidate_count",
    "unresolved_high_impact_operation_count",
    "supported_candidate_count",
    "partial_candidate_count",
    "unresolved_candidate_count",
    "complete_endpoint_candidate_count",
    "complete_span_candidate_count",
    "requires_human_review_count",
)


HIGH_IMPACT_OPERATION_TYPES = frozenset(
    {"FILE_WRITE", "PROCESS_EXEC", "NETWORK_SEND", "DYNAMIC_EXEC"}
)
FLOW_SOURCE_OPERATION_TYPES = frozenset({"FILE_READ", "ENV_READ", "NETWORK_RECEIVE"})
FLOW_SINK_OPERATION_TYPES = frozenset(
    {"FILE_WRITE", "PROCESS_EXEC", "NETWORK_SEND", "DYNAMIC_EXEC"}
)
SUPPORTED_OPERATION_TYPES = FLOW_SOURCE_OPERATION_TYPES | FLOW_SINK_OPERATION_TYPES
