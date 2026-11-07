"""Schemas for the versioned MG1 security-structure evidence extension."""
from __future__ import annotations

import pyarrow as pa


SCHEMA_VERSION_V1 = "mg1_security_structure_v1"
SCHEMA_VERSION = "mg1_security_structure_v2"
SUPPORTED_SCHEMA_VERSIONS = frozenset({SCHEMA_VERSION_V1, SCHEMA_VERSION})
TOOL_VERSION = "0.2.0"

VALUE_KINDS = frozenset({"LITERAL", "VARIABLE", "EXPRESSION", "UNKNOWN"})
RESOLUTION_STATUSES = frozenset(
    {"RESOLVED_LITERAL", "RESOLVED_BINDING", "PARTIAL", "UNRESOLVED", "NOT_APPLICABLE"}
)

_COMMON = [
    pa.field("case_id", pa.string(), nullable=False),
    pa.field("relative_path", pa.string(), nullable=False),
    pa.field("ast_entity_id", pa.string()),
    pa.field("callsite_id", pa.string()),
    pa.field("language_id", pa.string(), nullable=False),
    pa.field("line_start", pa.int64(), nullable=False),
    pa.field("line_end", pa.int64(), nullable=False),
    pa.field("column_start", pa.int64()),
    pa.field("column_end", pa.int64()),
    pa.field("evidence_ref", pa.string(), nullable=False),
    pa.field("resolution_status", pa.string(), nullable=False),
    pa.field("uncertainty_flags", pa.string(), nullable=False),
    pa.field("schema_version", pa.string(), nullable=False),
]

ARGUMENT_FACT_SCHEMA_V1 = pa.schema(
    [pa.field("argument_fact_id", pa.string(), nullable=False)]
    + _COMMON
    + [
        pa.field("argument_index", pa.int64()),
        pa.field("argument_name", pa.string()),
        pa.field("argument_role", pa.string(), nullable=False),
        pa.field("value_kind", pa.string(), nullable=False),
        pa.field("value_type", pa.string(), nullable=False),
        pa.field("normalized_value", pa.string()),
    ]
)

ARGUMENT_FACT_SCHEMA = pa.schema(
    [pa.field("argument_fact_id", pa.string(), nullable=False)]
    + _COMMON
    + [
        pa.field("argument_index", pa.int64()),
        pa.field("argument_name", pa.string()),
        pa.field("argument_role", pa.string(), nullable=False),
        pa.field("syntactic_occurrence", pa.string(), nullable=False),
        pa.field("value_kind", pa.string(), nullable=False),
        pa.field("value_type", pa.string(), nullable=False),
        pa.field("normalized_value", pa.string()),
    ]
)

TARGET_FACT_SCHEMA = pa.schema(
    [pa.field("target_fact_id", pa.string(), nullable=False)]
    + _COMMON
    + [
        pa.field("target_type", pa.string(), nullable=False),
        pa.field("value_kind", pa.string(), nullable=False),
        pa.field("normalized_value", pa.string()),
        pa.field("source_argument_fact_id", pa.string()),
    ]
)

BINDING_FACT_SCHEMA = pa.schema(
    [pa.field("binding_fact_id", pa.string(), nullable=False)]
    + _COMMON
    + [
        pa.field("binding_name", pa.string(), nullable=False),
        pa.field("binding_kind", pa.string(), nullable=False),
        pa.field("origin", pa.string(), nullable=False),
        pa.field("shadowed", pa.bool_(), nullable=False),
        pa.field("imported_from", pa.string()),
    ]
)

REFERENCE_FACT_SCHEMA = pa.schema(
    [pa.field("reference_fact_id", pa.string(), nullable=False)]
    + _COMMON
    + [
        pa.field("relation_type", pa.string(), nullable=False),
        pa.field("reference_kind", pa.string(), nullable=False),
        pa.field("value_kind", pa.string(), nullable=False),
        pa.field("normalized_value", pa.string()),
    ]
)

RSA_INVENTORY_SCHEMA = pa.schema(
    [
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("skill_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("dataset_relative_path", pa.string(), nullable=False),
        pa.field("file_sha256", pa.string(), nullable=False),
        pa.field("size_bytes", pa.int64(), nullable=False),
        pa.field("extension", pa.string(), nullable=False),
        pa.field("file_category", pa.string(), nullable=False),
        pa.field("has_skill_md", pa.bool_(), nullable=False),
        pa.field("inventory_status", pa.string(), nullable=False),
    ]
)

RSA_EVALUATION_SCHEMA = pa.schema(
    [
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("skill_id", pa.string(), nullable=False),
        pa.field("dataset_class", pa.string(), nullable=False),
    ]
)

RSA_FILE_COVERAGE_SCHEMA = pa.schema(
    [
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("file_sha256", pa.string(), nullable=False),
        pa.field("language_id", pa.string()),
        pa.field("parser_name", pa.string()),
        pa.field("parse_status", pa.string(), nullable=False),
        pa.field("entity_count", pa.int64(), nullable=False),
        pa.field("callsite_count", pa.int64(), nullable=False),
        pa.field("argument_fact_count", pa.int64(), nullable=False),
        pa.field("target_fact_count", pa.int64(), nullable=False),
        pa.field("binding_fact_count", pa.int64(), nullable=False),
        pa.field("reference_fact_count", pa.int64(), nullable=False),
        pa.field("error_type", pa.string()),
    ]
)

RSA_AST_ENTITY_SCHEMA = pa.schema(
    [
        pa.field("ast_entity_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("language_id", pa.string(), nullable=False),
        pa.field("native_kind", pa.string(), nullable=False),
        pa.field("normalized_kind", pa.string(), nullable=False),
        pa.field("line_start", pa.int64(), nullable=False),
        pa.field("line_end", pa.int64(), nullable=False),
        pa.field("column_start", pa.int64()),
        pa.field("column_end", pa.int64()),
        pa.field("evidence_ref", pa.string(), nullable=False),
    ]
)
