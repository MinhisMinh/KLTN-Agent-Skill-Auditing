"""Versioned contracts for MG2B conservative static dataflow evidence."""
from __future__ import annotations

from enum import Enum

import pyarrow as pa


MG2B_SCHEMA_VERSION = "mg2b_dataflow_v1"
MG2B_TOOL_VERSION = "0.1.0"


class FlowStatus(str, Enum):
    STATICALLY_SUPPORTED = "STATICALLY_SUPPORTED"
    POSSIBLE_BUT_UNRESOLVED = "POSSIBLE_BUT_UNRESOLVED"
    UNSUPPORTED = "UNSUPPORTED"
    NOT_OBSERVED = "NOT_OBSERVED"


class FlowKind(str, Enum):
    LOCAL_DEF_USE = "LOCAL_DEF_USE"


DATAFLOW_SCHEMA = pa.schema(
    [
        pa.field("flow_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("source_operation_id", pa.string(), nullable=False),
        pa.field("sink_operation_id", pa.string(), nullable=False),
        pa.field("flow_status", pa.string(), nullable=False),
        pa.field("flow_kind", pa.string(), nullable=False),
        pa.field("supporting_ast_entity_ids", pa.string(), nullable=False),
        pa.field("supporting_evidence_refs", pa.string(), nullable=False),
        pa.field("source_span", pa.string(), nullable=False),
        pa.field("sink_span", pa.string(), nullable=False),
        pa.field("analysis_method", pa.string(), nullable=False),
        pa.field("limitations", pa.string(), nullable=False),
        pa.field("schema_version", pa.string(), nullable=False),
    ]
)


DATAFLOW_COVERAGE_COLUMNS = (
    "case_id",
    "operation_count",
    "source_operation_count",
    "sink_operation_count",
    "eligible_file_count",
    "analyzed_file_count",
    "budget_exceeded_file_count",
    "unsupported_construct_count",
    "flow_candidate_count",
    "statically_supported_flow_count",
    "possible_but_unresolved_flow_count",
    "unsupported_flow_count",
    "not_observed_scope_count",
)
