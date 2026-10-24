"""Contracts for the zero-copy MG2 multilingual integration v2 bundle."""
from __future__ import annotations

import pyarrow as pa


MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION = "mg2_unified_multilang_graph_v2"
MG3_MULTILANG_INPUT_INTERFACE_VERSION = "mg3_multilang_input_interface_v2"
MG2_INTEGRATION_MULTILANG_TOOL_VERSION = "0.2.0"

ORIGIN_PYTHON_V1 = "python_mg2_v1"
ORIGIN_MULTILANG_V2 = "non_python_multilang_v2"
ORIGIN_POLICY_V1 = "python_mg2c_v1"

UNIFIED_OPERATION_SCHEMA = pa.schema(
    [
        pa.field("operation_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("language_id", pa.string(), nullable=False),
        pa.field("ast_entity_id", pa.string(), nullable=False),
        pa.field("source_ast_entity_id", pa.string(), nullable=False),
        pa.field("callsite_id", pa.string()),
        pa.field("operation_type", pa.string(), nullable=False),
        pa.field("callee_symbol", pa.string()),
        pa.field("resolved_api_symbol", pa.string()),
        pa.field("resolution_status", pa.string(), nullable=False),
        pa.field("analysis_status", pa.string(), nullable=False),
        pa.field("argument_summary", pa.string()),
        pa.field("catalog_rule_id", pa.string()),
        pa.field("catalog_version", pa.string(), nullable=False),
        pa.field("line_start", pa.int64(), nullable=False),
        pa.field("line_end", pa.int64(), nullable=False),
        pa.field("column_start", pa.int64()),
        pa.field("column_end", pa.int64()),
        pa.field("evidence_ref", pa.string(), nullable=False),
        pa.field("uncertainty_flags", pa.list_(pa.string()), nullable=False),
        pa.field("source_graph_schema_version", pa.string(), nullable=False),
        pa.field("source_parser", pa.string(), nullable=False),
        pa.field("origin_artifact", pa.string(), nullable=False),
        pa.field("origin_schema_version", pa.string(), nullable=False),
    ]
)

PYTHON_AST_MAPPING_SCHEMA = pa.schema(
    [
        pa.field("operation_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("source_ast_entity_id", pa.string(), nullable=False),
        pa.field("mapped_ast_entity_id", pa.string(), nullable=False),
        pa.field("callsite_id", pa.string(), nullable=False),
        pa.field("line_start", pa.int64(), nullable=False),
        pa.field("line_end", pa.int64(), nullable=False),
        pa.field("column_start", pa.int64()),
        pa.field("column_end", pa.int64()),
        pa.field("evidence_ref", pa.string(), nullable=False),
        pa.field("mapping_method", pa.string(), nullable=False),
    ]
)

UNIFIED_FLOW_SCHEMA = pa.schema(
    [
        pa.field("flow_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("language_id", pa.string(), nullable=False),
        pa.field("source_operation_id", pa.string(), nullable=False),
        pa.field("sink_operation_id", pa.string(), nullable=False),
        pa.field("source_ast_entity_id", pa.string(), nullable=False),
        pa.field("sink_ast_entity_id", pa.string(), nullable=False),
        pa.field("source_operation_type", pa.string(), nullable=False),
        pa.field("sink_operation_type", pa.string(), nullable=False),
        pa.field("source_analysis_status", pa.string(), nullable=False),
        pa.field("sink_analysis_status", pa.string(), nullable=False),
        pa.field("source_resolution_status", pa.string(), nullable=False),
        pa.field("sink_resolution_status", pa.string(), nullable=False),
        pa.field("flow_analysis_status", pa.string(), nullable=False),
        pa.field("flow_kind", pa.string(), nullable=False),
        pa.field("source_span", pa.string(), nullable=False),
        pa.field("sink_span", pa.string(), nullable=False),
        pa.field("ordered_evidence_ids", pa.string(), nullable=False),
        pa.field("propagation_steps", pa.string(), nullable=False),
        pa.field("limitations", pa.string(), nullable=False),
        pa.field("analysis_method", pa.string(), nullable=False),
        pa.field("rule_version", pa.string(), nullable=False),
        pa.field("origin_artifact", pa.string(), nullable=False),
        pa.field("origin_schema_version", pa.string(), nullable=False),
    ]
)

UNIFIED_EVIDENCE_SCHEMA = pa.schema(
    [
        pa.field("evidence_id", pa.string(), nullable=False),
        pa.field("source_evidence_id", pa.string()),
        pa.field("flow_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("language_id", pa.string(), nullable=False),
        pa.field("step_index", pa.int64(), nullable=False),
        pa.field("step_kind", pa.string(), nullable=False),
        pa.field("symbol", pa.string()),
        pa.field("line_start", pa.int64()),
        pa.field("line_end", pa.int64()),
        pa.field("column_start", pa.int64()),
        pa.field("column_end", pa.int64()),
        pa.field("evidence_ref", pa.string(), nullable=False),
        pa.field("uncertain", pa.bool_(), nullable=False),
        pa.field("origin_artifact", pa.string(), nullable=False),
        pa.field("origin_schema_version", pa.string(), nullable=False),
    ]
)

UNIFIED_POLICY_SCHEMA = pa.schema(
    [
        pa.field("assessment_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("operation_id", pa.string(), nullable=False),
        pa.field("language_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("task_id", pa.string()),
        pa.field("policy_id", pa.string()),
        pa.field("policy_version", pa.string()),
        pa.field("policy_assessment_status", pa.string(), nullable=False),
        pa.field("operation_type", pa.string(), nullable=False),
        pa.field("normalized_target", pa.string()),
        pa.field("target_status", pa.string(), nullable=False),
        pa.field("matched_rule_refs", pa.string(), nullable=False),
        pa.field("decision_reason", pa.string(), nullable=False),
        pa.field("evidence_refs", pa.string(), nullable=False),
        pa.field("analysis_method", pa.string(), nullable=False),
        pa.field("limitations", pa.string(), nullable=False),
        pa.field("policy_coverage_status", pa.string(), nullable=False),
        pa.field("origin_artifact", pa.string(), nullable=False),
        pa.field("origin_schema_version", pa.string(), nullable=False),
    ]
)

LANGUAGE_COVERAGE_COLUMNS = (
    "language_id", "operation_count", "flow_count", "statically_supported_flow_count",
    "possible_but_unresolved_flow_count", "policy_assessment_record_count",
    "policy_evaluated_operation_count", "policy_unavailable_operation_count",
)

UNCERTAINTY_COLUMNS = ("dimension", "value", "count")
LIMITATION_COLUMNS = ("scope", "language_id", "limitation", "count")
REVIEW_COLUMNS = (
    "record_type", "record_id", "case_id", "relative_path", "language_id",
    "status", "origin_artifact", "evidence_refs", "human_verdict",
    "reviewer_id", "review_notes",
)

FORBIDDEN_FIELDS = frozenset(
    {"label", "ground_truth", "malicious", "is_malicious", "risk", "risk_label", "prediction"}
)
