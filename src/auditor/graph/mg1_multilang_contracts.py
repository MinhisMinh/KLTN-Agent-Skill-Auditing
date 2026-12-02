"""Versioned schemas and constants for MG1 multilingual structural v2."""
from __future__ import annotations

import pyarrow as pa


MG1_MULTILANG_GRAPH_SCHEMA_VERSION_V2 = "mg1_multilang_graph_v2"
MG1_MULTILANG_AST_SCHEMA_VERSION_V2 = "mg1_multilang_ast_v2"
MG1_MULTILANG_GRAPH_SCHEMA_VERSION = "mg1_multilang_graph_v2_1"
MG1_MULTILANG_AST_SCHEMA_VERSION = "mg1_multilang_ast_v2_1"
SUPPORTED_MG1_MULTILANG_GRAPH_SCHEMAS = frozenset(
    {MG1_MULTILANG_GRAPH_SCHEMA_VERSION_V2, MG1_MULTILANG_GRAPH_SCHEMA_VERSION}
)
SUPPORTED_MG1_MULTILANG_AST_SCHEMAS = frozenset(
    {MG1_MULTILANG_AST_SCHEMA_VERSION_V2, MG1_MULTILANG_AST_SCHEMA_VERSION}
)
MG1_MULTILANG_CALLSITE_SCHEMA_VERSION = "mg1_multilang_callsites_v1"
MG1_MULTILANG_OPERATION_CATALOG_VERSION = "mg1_multilang_operation_catalog_v1"
MG1_MULTILANG_TOOL_VERSION = "0.2.0"

PARSE_STATUSES = frozenset(
    {
        "unsupported",
        "decode_failure",
        "source_size_limit",
        "parser_unavailable",
        "parse_error",
        "time_budget_exceeded",
        "parsed",
        "parsed_entity_limit_exceeded",
        "parsed_depth_limit_exceeded",
    }
)

FILE_COVERAGE_SCHEMA = pa.schema(
    [
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("extension", pa.string(), nullable=False),
        pa.field("language_id", pa.string()),
        pa.field("detection_method", pa.string()),
        pa.field("eligible", pa.bool_(), nullable=False),
        pa.field("parser_name", pa.string()),
        pa.field("parser_version", pa.string()),
        pa.field("parse_status", pa.string(), nullable=False),
        pa.field("source_size_bytes", pa.int64(), nullable=False),
        pa.field("entity_count", pa.int64(), nullable=False),
        pa.field("structural_edge_count", pa.int64(), nullable=False),
        pa.field("max_observed_depth", pa.int64(), nullable=False),
        pa.field("parse_elapsed_ms", pa.float64()),
        pa.field("error_type", pa.string()),
    ]
)

CALLSITE_SCHEMA = pa.schema(
    [
        pa.field("callsite_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("ast_entity_id", pa.string(), nullable=False),
        pa.field("language_id", pa.string(), nullable=False),
        pa.field("native_ast_kind", pa.string(), nullable=False),
        pa.field("normalized_entity_kind", pa.string(), nullable=False),
        pa.field("syntactic_symbol", pa.string()),
        pa.field("resolution_status", pa.string(), nullable=False),
        pa.field("line_start", pa.int64(), nullable=False),
        pa.field("line_end", pa.int64(), nullable=False),
        pa.field("column_start", pa.int64()),
        pa.field("column_end", pa.int64()),
        pa.field("evidence_ref", pa.string(), nullable=False),
        pa.field("operation_type", pa.string()),
        pa.field("catalog_symbol", pa.string()),
        pa.field("operation_analysis_status", pa.string(), nullable=False),
        pa.field("flow_analysis_status", pa.string(), nullable=False),
        pa.field("catalog_version", pa.string(), nullable=False),
    ]
)

CASE_COVERAGE_COLUMNS = (
    "case_id",
    "total_file_count",
    "eligible_file_count",
    "parsed_file_count",
    "parse_error_file_count",
    "unsupported_file_count",
    "decode_failure_file_count",
    "budget_exceeded_file_count",
    "structural_entity_count",
    "structural_edge_count",
    "callsite_count",
    "has_structural_coverage",
)

LANGUAGE_COVERAGE_COLUMNS = (
    "language_id",
    "extension",
    "total_file_count",
    "eligible_file_count",
    "parsed_file_count",
    "parse_error_file_count",
    "unsupported_file_count",
    "decode_failure_file_count",
    "budget_exceeded_file_count",
    "structural_entity_count",
    "structural_edge_count",
    "case_count",
    "parsed_case_count",
)

REQUIRED_AST_ATTRIBUTES = frozenset(
    {
        "attribute_schema_version",
        "language_id",
        "parser_name",
        "parser_version",
        "native_ast_kind",
        "normalized_kind",
        "line_start",
        "line_end",
        "column_start",
        "column_end",
        "syntactic_symbol",
        "resolution_status",
        "static_analysis_status",
        "evidence_level",
    }
)
