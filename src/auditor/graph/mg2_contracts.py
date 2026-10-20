"""Versioned contracts for MG2A security-operation evidence."""
from __future__ import annotations

from enum import Enum

import pyarrow as pa


MG2A_SCHEMA_VERSION = "mg2a_operations_v1"
MG2A_CATALOG_VERSION = "mg2a_python_api_catalog_v1"
MG2A_TOOL_VERSION = "0.1.0"


class OperationType(str, Enum):
    FILE_READ = "FILE_READ"
    FILE_WRITE = "FILE_WRITE"
    PROCESS_EXEC = "PROCESS_EXEC"
    NETWORK_SEND = "NETWORK_SEND"
    NETWORK_RECEIVE = "NETWORK_RECEIVE"
    ENV_READ = "ENV_READ"
    DYNAMIC_EXEC = "DYNAMIC_EXEC"


class ResolutionStatus(str, Enum):
    RESOLVED = "RESOLVED"
    SHADOWED = "SHADOWED"
    UNBOUND_NAME = "UNBOUND_NAME"
    UNRESOLVED_DYNAMIC = "UNRESOLVED_DYNAMIC"


class AnalysisStatus(str, Enum):
    STATICALLY_RESOLVED = "STATICALLY_RESOLVED"
    APPROXIMATE_CATEGORY = "APPROXIMATE_CATEGORY"
    POSSIBLE_BUT_UNRESOLVED = "POSSIBLE_BUT_UNRESOLVED"


OPERATION_SCHEMA = pa.schema(
    [
        pa.field("operation_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("ast_entity_id", pa.string(), nullable=False),
        pa.field("operation_type", pa.string(), nullable=False),
        pa.field("callee_symbol", pa.string()),
        pa.field("resolved_api_symbol", pa.string()),
        pa.field("resolution_status", pa.string(), nullable=False),
        pa.field("line_start", pa.int64(), nullable=False),
        pa.field("line_end", pa.int64(), nullable=False),
        pa.field("column_start", pa.int64()),
        pa.field("column_end", pa.int64()),
        pa.field("argument_summary", pa.string(), nullable=False),
        pa.field("evidence_ref", pa.string(), nullable=False),
        pa.field("catalog_version", pa.string(), nullable=False),
        pa.field("analysis_status", pa.string(), nullable=False),
    ]
)


OPERATION_COVERAGE_COLUMNS = (
    "case_id",
    "python_file_count",
    "ast_available_file_count",
    "ast_parse_error_file_count",
    "ast_not_available_file_count",
    "callsite_count",
    "catalog_candidate_call_count",
    "operation_count",
    "resolved_operation_count",
    "approximate_operation_count",
    "unresolved_operation_count",
    "missing_mg1_call_entity_count",
)
