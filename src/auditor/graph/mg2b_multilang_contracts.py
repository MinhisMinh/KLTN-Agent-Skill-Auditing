"""Versioned contracts for the MG2B multilingual non-Python dataflow delta."""
from __future__ import annotations

import pyarrow as pa


MG2B_MULTILANG_SCHEMA_VERSION = "mg2b_multilang_flows_v2"
MG2B_MULTILANG_RULE_VERSION = "mg2b_multilang_rules_v2"
MG2B_MULTILANG_TOOL_VERSION = "0.2.0"

FLOW_STATUSES = frozenset({"STATICALLY_SUPPORTED", "POSSIBLE_BUT_UNRESOLVED"})
FLOW_KINDS = frozenset(
    {"LOCAL_DEF_USE", "SHELL_PIPELINE", "SHELL_REDIRECTION"}
)

FLOW_SCHEMA = pa.schema(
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
        pa.field("flow_status", pa.string(), nullable=False),
        pa.field("flow_kind", pa.string(), nullable=False),
        pa.field("source_span", pa.string(), nullable=False),
        pa.field("sink_span", pa.string(), nullable=False),
        pa.field("propagation_steps", pa.string(), nullable=False),
        pa.field("evidence_refs", pa.string(), nullable=False),
        pa.field("limitations", pa.string(), nullable=False),
        pa.field("analysis_method", pa.string(), nullable=False),
        pa.field("rule_version", pa.string(), nullable=False),
        pa.field("schema_version", pa.string(), nullable=False),
    ]
)

EVIDENCE_SCHEMA = pa.schema(
    [
        pa.field("evidence_id", pa.string(), nullable=False),
        pa.field("flow_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("language_id", pa.string(), nullable=False),
        pa.field("step_index", pa.int64(), nullable=False),
        pa.field("step_kind", pa.string(), nullable=False),
        pa.field("symbol", pa.string()),
        pa.field("line_start", pa.int64(), nullable=False),
        pa.field("line_end", pa.int64(), nullable=False),
        pa.field("column_start", pa.int64()),
        pa.field("column_end", pa.int64()),
        pa.field("evidence_ref", pa.string(), nullable=False),
        pa.field("uncertain", pa.bool_(), nullable=False),
        pa.field("schema_version", pa.string(), nullable=False),
    ]
)

FILE_COVERAGE_COLUMNS = (
    "case_id", "relative_path", "language_id", "operation_count",
    "source_operation_count", "sink_operation_count", "analysis_status",
    "statement_count", "ast_node_count", "unsupported_construct_count",
    "flow_candidate_count", "statically_supported_flow_count",
    "possible_but_unresolved_flow_count", "limitation_count",
)

LANGUAGE_COVERAGE_COLUMNS = (
    "language_id", "eligible_file_count", "analyzed_file_count",
    "budget_exceeded_file_count", "analysis_error_file_count",
    "operation_count", "source_operation_count", "sink_operation_count",
    "flow_candidate_count", "statically_supported_flow_count",
    "possible_but_unresolved_flow_count", "case_count",
    "cases_with_flow_count",
)

DISTRIBUTION_COLUMNS = ("value", "count")

LIMITATION_COLUMNS = ("language_id", "limitation", "count")

REVIEW_QUEUE_COLUMNS = (
    "flow_id", "language_id", "case_id", "relative_path", "flow_status",
    "flow_kind", "source_operation_type", "sink_operation_type",
    "source_span", "sink_span", "propagation_steps", "evidence_refs",
    "limitations", "human_verdict", "reviewer_id", "review_notes",
)
