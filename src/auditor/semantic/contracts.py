"""Versioned SEM1 artifact schemas."""
from __future__ import annotations

import pyarrow as pa

SCHEMA_VERSION = "sem1_infrastructure_pilot_v1"
TOOL_VERSION = "0.1.0"
REQUIRED_FILES = (
    "manifest.json",
    "workflow_runs.parquet",
    "llm_calls.parquet",
    "endpoint_health.parquet",
    "run_validation.json",
)

WORKFLOW_RUN_SCHEMA = pa.schema([
    pa.field("run_id", pa.string(), nullable=False),
    pa.field("schema_version", pa.string(), nullable=False),
    pa.field("status", pa.string(), nullable=False),
    pa.field("started_at_utc", pa.string(), nullable=False),
    pa.field("finished_at_utc", pa.string(), nullable=False),
    pa.field("duration_ms", pa.float64(), nullable=False),
    pa.field("mock", pa.bool_(), nullable=False),
    pa.field("resumed", pa.bool_(), nullable=False),
    pa.field("model", pa.string(), nullable=False),
    pa.field("error_category", pa.string()),
    pa.field("attempt_count", pa.int64(), nullable=False),
    pa.field("trace_status", pa.string(), nullable=False),
])

LLM_CALL_SCHEMA = pa.schema([
    pa.field("call_id", pa.string(), nullable=False),
    pa.field("run_id", pa.string(), nullable=False),
    pa.field("model_requested", pa.string(), nullable=False),
    pa.field("model_reported", pa.string()),
    pa.field("status", pa.string(), nullable=False),
    pa.field("attempt_count", pa.int64(), nullable=False),
    pa.field("latency_ms", pa.float64()),
    pa.field("prompt_tokens", pa.int64()),
    pa.field("completion_tokens", pa.int64()),
    pa.field("total_tokens", pa.int64()),
    pa.field("request_sha256", pa.string(), nullable=False),
    pa.field("response_sha256", pa.string()),
    pa.field("response_char_count", pa.int64()),
    pa.field("error_category", pa.string()),
    pa.field("response_storage_policy", pa.string(), nullable=False),
])

ENDPOINT_HEALTH_SCHEMA = pa.schema([
    pa.field("run_id", pa.string(), nullable=False),
    pa.field("checked_at_utc", pa.string(), nullable=False),
    pa.field("process_started", pa.bool_(), nullable=False),
    pa.field("endpoint_reachable", pa.bool_(), nullable=False),
    pa.field("authenticated", pa.bool_(), nullable=False),
    pa.field("model_loaded", pa.bool_(), nullable=False),
    pa.field("inference_passed", pa.bool_(), nullable=False),
    pa.field("model", pa.string(), nullable=False),
    pa.field("latency_ms", pa.float64()),
    pa.field("error_category", pa.string()),
    pa.field("gpu_telemetry_status", pa.string(), nullable=False),
    pa.field("gpu_count", pa.int64()),
    pa.field("gpu_memory_used_mb", pa.float64()),
])
