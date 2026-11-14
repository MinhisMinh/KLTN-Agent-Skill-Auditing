"""Versioned Arrow contracts for IOC evidence and graph deltas."""
from __future__ import annotations

import pyarrow as pa

TOOL_VERSION = "0.1.0"
IOC_SCHEMA_VERSION = "ioc_records_v1"
VT_SCHEMA_VERSION = "vt_enrichment_v1"
GRAPH_SCHEMA_VERSION = "ioc_graph_delta_v1"
TRACE_SCHEMA_VERSION = "ioc_pipeline_trace_v1"

IOC_SCHEMA = pa.schema([
    pa.field("ioc_id", pa.string(), nullable=False),
    pa.field("case_id", pa.string(), nullable=False),
    pa.field("relative_path", pa.string(), nullable=False),
    pa.field("source_sha256", pa.string(), nullable=False),
    pa.field("ioc_type", pa.string(), nullable=False),
    pa.field("normalized_value", pa.string(), nullable=False),
    pa.field("source_kind", pa.string(), nullable=False),
    pa.field("extraction_method", pa.string(), nullable=False),
    pa.field("line_start", pa.int64(), nullable=False),
    pa.field("line_end", pa.int64(), nullable=False),
    pa.field("column_start", pa.int64(), nullable=False),
    pa.field("column_end", pa.int64(), nullable=False),
    pa.field("ast_entity_id", pa.string()),
    pa.field("operation_id", pa.string()),
    pa.field("flow_id", pa.string()),
    pa.field("evidence_ref", pa.string(), nullable=False),
    pa.field("resolution_status", pa.string(), nullable=False),
    pa.field("observation_status", pa.string(), nullable=False),
    pa.field("uncertainty_flags", pa.list_(pa.string()), nullable=False),
    pa.field("schema_version", pa.string(), nullable=False),
])

VT_SCHEMA = pa.schema([
    pa.field("ioc_id", pa.string(), nullable=False),
    pa.field("provider", pa.string(), nullable=False),
    pa.field("lookup_status", pa.string(), nullable=False),
    pa.field("malicious_count", pa.int64()),
    pa.field("suspicious_count", pa.int64()),
    pa.field("harmless_count", pa.int64()),
    pa.field("undetected_count", pa.int64()),
    pa.field("reputation", pa.int64()),
    pa.field("tags", pa.list_(pa.string()), nullable=False),
    pa.field("last_analysis_timestamp", pa.string()),
    pa.field("queried_at_utc", pa.string()),
    pa.field("cache_status", pa.string(), nullable=False),
    pa.field("provider_report_id", pa.string()),
    pa.field("uncertainty_flags", pa.list_(pa.string()), nullable=False),
    pa.field("schema_version", pa.string(), nullable=False),
])

GRAPH_NODE_SCHEMA = pa.schema([
    pa.field("node_id", pa.string(), nullable=False),
    pa.field("node_type", pa.string(), nullable=False),
    pa.field("case_id", pa.string(), nullable=False),
    pa.field("source_record_id", pa.string(), nullable=False),
    pa.field("attributes_json", pa.string(), nullable=False),
    pa.field("schema_version", pa.string(), nullable=False),
])

GRAPH_EDGE_SCHEMA = pa.schema([
    pa.field("edge_id", pa.string(), nullable=False),
    pa.field("edge_type", pa.string(), nullable=False),
    pa.field("case_id", pa.string(), nullable=False),
    pa.field("source_id", pa.string(), nullable=False),
    pa.field("target_id", pa.string(), nullable=False),
    pa.field("evidence_ref", pa.string(), nullable=False),
    pa.field("schema_version", pa.string(), nullable=False),
])

