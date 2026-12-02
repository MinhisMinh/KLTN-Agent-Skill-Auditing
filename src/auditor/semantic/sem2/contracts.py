"""Versioned SEM2 schemas and controlled vocabularies."""
from __future__ import annotations

import pyarrow as pa

SEM2_SCHEMA_VERSION = "sem2_evidence_grounding_v2"
CLAIM_SCHEMA_VERSION = "sem2_claims_v2"
CANDIDATE_SCHEMA_VERSION = "sem2_claim_evidence_candidates_v1"
SEM3_INTERFACE_VERSION = "sem3_input_contract_v1"
TOOL_VERSION = "0.1.0"

CLAIM_CATEGORIES = frozenset({
    "FILE_ACCESS", "NETWORK_ACCESS", "PROCESS_EXECUTION", "DYNAMIC_EXECUTION",
    "DATA_HANDLING", "EXTERNAL_SERVICE", "PERMISSION_SCOPE",
    "ENVIRONMENT_INTERACTION", "OTHER",
})
MODALITIES = frozenset({"ASSERTED", "OPTIONAL", "CONDITIONAL", "NEGATED", "UNCLEAR"})
POLARITIES = frozenset({"AFFIRMED", "NEGATED", "UNCLEAR"})

DOCUMENT_SCHEMA = pa.schema([
    pa.field("case_id", pa.string(), nullable=False),
    pa.field("skill_id", pa.string()),
    pa.field("document_path", pa.string(), nullable=False),
    pa.field("original_dataset", pa.string()),
    pa.field("original_folder", pa.string()),
    pa.field("original_relative_path", pa.string()),
    pa.field("source_kind", pa.string(), nullable=False),
    pa.field("load_status", pa.string(), nullable=False),
    pa.field("document_sha256", pa.string()),
    pa.field("size_bytes", pa.int64()),
    pa.field("character_count", pa.int64()),
    pa.field("line_count", pa.int64()),
    pa.field("estimated_tokens", pa.int64()),
    pa.field("segment_count", pa.int64(), nullable=False),
    pa.field("failure_reason", pa.string()),
])

CLAIM_SCHEMA = pa.schema([
    pa.field("claim_id", pa.string(), nullable=False),
    pa.field("case_id", pa.string(), nullable=False),
    pa.field("skill_id", pa.string()),
    pa.field("document_path", pa.string(), nullable=False),
    pa.field("original_dataset", pa.string()),
    pa.field("original_folder", pa.string()),
    pa.field("original_relative_path", pa.string()),
    pa.field("claim_category", pa.string(), nullable=False),
    pa.field("claim_text", pa.string(), nullable=False),
    pa.field("normalized_action", pa.string(), nullable=False),
    pa.field("normalized_target", pa.string()),
    pa.field("subject_or_actor", pa.string()),
    pa.field("modality", pa.string(), nullable=False),
    pa.field("polarity", pa.string(), nullable=False),
    pa.field("source_line_start", pa.int64(), nullable=False),
    pa.field("source_line_end", pa.int64(), nullable=False),
    pa.field("source_excerpt_sha256", pa.string(), nullable=False),
    pa.field("source_excerpt", pa.string(), nullable=False),
    pa.field("extraction_method", pa.string(), nullable=False),
    pa.field("model_id", pa.string(), nullable=False),
    pa.field("prompt_version", pa.string(), nullable=False),
    pa.field("schema_version", pa.string(), nullable=False),
    pa.field("extraction_status", pa.string(), nullable=False),
    pa.field("review_status", pa.string(), nullable=False),
    pa.field("uncertainty_reason", pa.string()),
])

EVIDENCE_SCHEMA = pa.schema([
    pa.field("evidence_candidate_id", pa.string(), nullable=False),
    pa.field("case_id", pa.string(), nullable=False),
    pa.field("evidence_kind", pa.string(), nullable=False),
    pa.field("operation_id", pa.string()),
    pa.field("flow_id", pa.string()),
    pa.field("evidence_id", pa.string()),
    pa.field("relative_path", pa.string(), nullable=False),
    pa.field("language_id", pa.string(), nullable=False),
    pa.field("operation_type", pa.string()),
    pa.field("argument_summary", pa.string()),
    pa.field("analysis_status", pa.string(), nullable=False),
    pa.field("resolution_status", pa.string()),
    pa.field("line_start", pa.int64()),
    pa.field("line_end", pa.int64()),
    pa.field("evidence_ref", pa.string()),
    pa.field("uncertainty_flags", pa.list_(pa.string()), nullable=False),
    pa.field("source_artifact", pa.string(), nullable=False),
])

LINK_SCHEMA = pa.schema([
    pa.field("candidate_id", pa.string(), nullable=False),
    pa.field("case_id", pa.string(), nullable=False),
    pa.field("claim_id", pa.string(), nullable=False),
    pa.field("evidence_kind", pa.string(), nullable=False),
    pa.field("operation_id", pa.string()),
    pa.field("flow_id", pa.string()),
    pa.field("evidence_id", pa.string()),
    pa.field("retrieval_method", pa.string(), nullable=False),
    pa.field("retrieval_score", pa.float64(), nullable=False),
    pa.field("rank", pa.int64(), nullable=False),
    pa.field("analysis_status", pa.string(), nullable=False),
    pa.field("uncertainty_flags", pa.list_(pa.string()), nullable=False),
    pa.field("source_artifact", pa.string(), nullable=False),
    pa.field("schema_version", pa.string(), nullable=False),
])

COVERAGE_SCHEMA = pa.schema([
    pa.field("case_id", pa.string(), nullable=False),
    pa.field("document_status", pa.string(), nullable=False),
    pa.field("extraction_status", pa.string(), nullable=False),
    pa.field("claim_count", pa.int64(), nullable=False),
    pa.field("operation_count", pa.int64(), nullable=False),
    pa.field("flow_count", pa.int64(), nullable=False),
    pa.field("flow_evidence_count", pa.int64(), nullable=False),
    pa.field("link_count", pa.int64(), nullable=False),
    pa.field("no_retrieved_evidence_count", pa.int64(), nullable=False),
    pa.field("policy_coverage_status", pa.string(), nullable=False),
])

EXTRACTION_RUN_SCHEMA = pa.schema([
    pa.field("run_id", pa.string(), nullable=False),
    pa.field("case_id", pa.string(), nullable=False),
    pa.field("mode", pa.string(), nullable=False),
    pa.field("status", pa.string(), nullable=False),
    pa.field("segment_count", pa.int64(), nullable=False),
    pa.field("attempt_count", pa.int64(), nullable=False),
    pa.field("latency_ms", pa.float64()),
    pa.field("prompt_tokens", pa.int64()),
    pa.field("completion_tokens", pa.int64()),
    pa.field("error_category", pa.string()),
])

TABLE_SCHEMAS = {
    "document_inventory.parquet": DOCUMENT_SCHEMA,
    "semantic_claims.parquet": CLAIM_SCHEMA,
    "evidence_candidates.parquet": EVIDENCE_SCHEMA,
    "claim_evidence_candidates.parquet": LINK_SCHEMA,
    "case_coverage.parquet": COVERAGE_SCHEMA,
    "extraction_runs.parquet": EXTRACTION_RUN_SCHEMA,
}
REQUIRED_FILES = (*TABLE_SCHEMAS, "manifest.json", "run_validation.json", "sem3_input_contract.json")
