"""Versioned contracts for the MG2A multilingual non-Python delta."""
from __future__ import annotations

from enum import Enum

import pyarrow as pa


MG2A_MULTILANG_SCHEMA_VERSION = "mg2a_multilang_operations_v2"
MG2A_MULTILANG_CATALOG_VERSION = "mg2a_multilang_catalog_v2"
MG2A_MULTILANG_TOOL_VERSION = "0.2.0"


class MultilangResolutionStatus(str, Enum):
    RESOLVED_IMPORT = "RESOLVED_IMPORT"
    RESOLVED_GLOBAL = "RESOLVED_GLOBAL"
    SYNTACTIC_LITERAL = "SYNTACTIC_LITERAL"
    SHADOWED = "SHADOWED"
    UNBOUND_NAME = "UNBOUND_NAME"
    UNRESOLVED_DYNAMIC = "UNRESOLVED_DYNAMIC"
    UNSUPPORTED_RESOLUTION = "UNSUPPORTED_RESOLUTION"


class MultilangAnalysisStatus(str, Enum):
    STATICALLY_RESOLVED = "STATICALLY_RESOLVED"
    APPROXIMATE_CATEGORY = "APPROXIMATE_CATEGORY"
    POSSIBLE_BUT_UNRESOLVED = "POSSIBLE_BUT_UNRESOLVED"


OPERATION_TYPES = frozenset(
    {
        "FILE_READ",
        "FILE_WRITE",
        "PROCESS_EXEC",
        "DYNAMIC_EXEC",
        "ENV_READ",
        "NETWORK_SEND",
        "NETWORK_RECEIVE",
    }
)

MULTILANG_OPERATION_SCHEMA = pa.schema(
    [
        pa.field("operation_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("language_id", pa.string(), nullable=False),
        pa.field("ast_entity_id", pa.string(), nullable=False),
        pa.field("callsite_id", pa.string()),
        pa.field("operation_type", pa.string(), nullable=False),
        pa.field("callee_symbol", pa.string()),
        pa.field("resolved_api_symbol", pa.string()),
        pa.field("resolution_status", pa.string(), nullable=False),
        pa.field("analysis_status", pa.string(), nullable=False),
        pa.field("catalog_rule_id", pa.string(), nullable=False),
        pa.field("catalog_version", pa.string(), nullable=False),
        pa.field("line_start", pa.int64(), nullable=False),
        pa.field("line_end", pa.int64(), nullable=False),
        pa.field("column_start", pa.int64()),
        pa.field("column_end", pa.int64()),
        pa.field("evidence_ref", pa.string(), nullable=False),
        pa.field("uncertainty_flags", pa.list_(pa.string()), nullable=False),
        pa.field("source_graph_schema_version", pa.string(), nullable=False),
        pa.field("source_parser", pa.string(), nullable=False),
    ]
)

OPERATION_COVERAGE_COLUMNS = (
    "case_id",
    "relative_path",
    "language_id",
    "extension",
    "parse_status",
    "parser_name",
    "operation_analysis_status",
    "callsite_count",
    "catalogued_callsite_count",
    "not_catalogued_callsite_count",
    "operation_count",
    "resolved_operation_count",
    "unresolved_operation_count",
)

LANGUAGE_OPERATION_COVERAGE_COLUMNS = (
    "language_id",
    "extension",
    "eligible_file_count",
    "parsed_file_count",
    "analyzed_file_count",
    "files_with_operation_count",
    "callsite_count",
    "catalogued_callsite_count",
    "not_catalogued_callsite_count",
    "operation_count",
    "resolved_operation_count",
    "unresolved_operation_count",
    "case_count",
    "cases_with_operation_count",
)

CASE_OPERATION_COVERAGE_COLUMNS = (
    "case_id",
    "eligible_non_python_file_count",
    "parsed_non_python_file_count",
    "analyzed_non_python_file_count",
    "files_with_operation_count",
    "operation_count",
    "resolved_operation_count",
    "unresolved_operation_count",
    "has_operation_candidate",
    "has_unresolved_operation",
    "lacks_supported_operation_analysis",
)

DISTRIBUTION_COLUMNS = ("value", "count")

CATALOG_RULE_COVERAGE_COLUMNS = (
    "catalog_rule_id",
    "language_id",
    "operation_type",
    "count",
)

REVIEW_QUEUE_COLUMNS = (
    "operation_id",
    "language_id",
    "case_id",
    "relative_path",
    "line_start",
    "line_end",
    "column_start",
    "column_end",
    "catalog_rule_id",
    "proposed_operation_type",
    "resolution_status",
    "analysis_status",
    "evidence_ref",
    "human_verdict",
    "reviewer_id",
    "review_notes",
)
