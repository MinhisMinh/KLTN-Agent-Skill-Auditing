"""Typed contracts and deterministic identifiers for the MG0 graph."""
from __future__ import annotations

import hashlib
import json
from enum import Enum
from typing import Any

import pyarrow as pa


GRAPH_SCHEMA_VERSION = "mg0_graph_v1"
MG1_GRAPH_SCHEMA_VERSION = "mg1_graph_v1"
AST_SCHEMA_VERSION = "mg1_python_ast_v1"
MG1_MULTILANG_GRAPH_SCHEMA_VERSION = "mg1_multilang_graph_v2"
TOOL_VERSION = "0.1.0"

CAPABILITY_CATEGORIES = frozenset(
    {
        "dependency_install",
        "deserialization",
        "dynamic_execution",
        "dynamic_import",
        "environment_access",
        "filesystem_delete",
        "filesystem_write",
        "network_access",
        "persistence",
        "privilege_change",
        "process_execution",
    }
)
FINDING_CATEGORIES = CAPABILITY_CATEGORIES | {"encoding_indicator"}
KNOWN_STATIC_STATUSES = frozenset(
    {
        "encoding_scan_only",
        "lexical_only",
        "not_decoded",
        "python_ast_parse_error",
        "python_ast_parsed",
    }
)


class NodeType(str, Enum):
    SKILL = "Skill"
    FILE = "File"
    STATIC_FINDING = "StaticFinding"
    API_CAPABILITY = "APICapability"
    AST_ENTITY = "ASTEntity"
    OPERATION = "Operation"
    POLICY_ASSESSMENT = "PolicyAssessment"


class EdgeType(str, Enum):
    SKILL_CONTAINS_FILE = "SKILL_CONTAINS_FILE"
    FILE_HAS_FINDING = "FILE_HAS_FINDING"
    FINDING_MATCHES_CAPABILITY = "FINDING_MATCHES_CAPABILITY"
    FILE_HAS_AST_ROOT = "FILE_HAS_AST_ROOT"
    AST_CONTAINS_ENTITY = "AST_CONTAINS_ENTITY"
    AST_REPRESENTS_OPERATION = "AST_REPRESENTS_OPERATION"
    STATIC_DATA_DEPENDENCY = "STATIC_DATA_DEPENDENCY"
    POLICY_ASSESSES_OPERATION = "POLICY_ASSESSES_OPERATION"


class ProvenanceLevel(str, Enum):
    DIRECT_JOIN = "direct_join"
    STATIC_INDICATOR = "static_indicator"
    STATIC_STRUCTURE = "static_structure"
    STATIC_OPERATION = "static_operation"
    STATIC_DATAFLOW = "static_dataflow"
    POLICY_ASSESSMENT = "policy_assessment"


FORBIDDEN_FIELDS = frozenset(
    {
        "judgment",
        "risk_labels",
        "attack_pattern",
        "source",
        "family_id",
        "subfamily_id",
        "primary_pattern",
        "manual_review_required",
        "previous_judgment",
        "label_rationale",
        "vuln_signals",
        "base_category",
        "random_stratified_split",
        "cluster_grouped_split",
        "source_holdout_split",
    }
)

CASE_COLUMNS = ("case_id",)
FILE_COLUMNS = (
    "case_id",
    "relative_path",
    "role",
    "extension",
    "size_bytes",
    "decode_status",
    "static_analysis_status",
)
FINDING_COLUMNS = (
    "finding_id",
    "case_id",
    "relative_path",
    "line_start",
    "line_end",
    "column_start",
    "column_end",
    "rule_id",
    "category",
    "matcher",
    "symbol",
    "metric_value",
    "ruleset_version",
)

NODE_SCHEMA = pa.schema(
    [
        pa.field("node_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("node_type", pa.string(), nullable=False),
        pa.field("relative_path", pa.string()),
        pa.field("attributes_json", pa.string(), nullable=False),
        pa.field("evidence_ref", pa.string()),
    ]
)

EDGE_SCHEMA = pa.schema(
    [
        pa.field("edge_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("source_node_id", pa.string(), nullable=False),
        pa.field("target_node_id", pa.string(), nullable=False),
        pa.field("edge_type", pa.string(), nullable=False),
        pa.field("evidence_ref", pa.string()),
        pa.field("provenance_level", pa.string(), nullable=False),
        pa.field("attributes_json", pa.string(), nullable=False),
    ]
)

COVERAGE_COLUMNS = (
    "case_id",
    "node_count",
    "edge_count",
    "file_node_count",
    "static_finding_node_count",
    "api_capability_node_count",
    "skill_contains_file_edge_count",
    "file_has_finding_edge_count",
    "finding_matches_capability_edge_count",
    "decoded_file_count",
    "not_decoded_file_count",
    "ast_parse_error_file_count",
    "api_analysis_not_applicable_file_count",
    "api_analysis_not_available_file_count",
    "unknown_status_file_count",
)

MG1_COVERAGE_COLUMNS = COVERAGE_COLUMNS + (
    "python_file_count",
    "ast_parsed_file_count",
    "ast_parse_error_file_count",
    "ast_not_available_file_count",
    "ast_entity_limit_exceeded_file_count",
    "ast_entity_node_count",
    "ast_root_edge_count",
    "ast_contains_edge_count",
)


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def stable_id(kind: str, **identity: Any) -> str:
    return versioned_stable_id(GRAPH_SCHEMA_VERSION, kind, **identity)


def versioned_stable_id(schema_version: str, kind: str, **identity: Any) -> str:
    payload = {
        "schema_version": schema_version,
        "kind": kind,
        **identity,
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def attributes(**values: Any) -> str:
    return versioned_attributes(GRAPH_SCHEMA_VERSION, **values)


def versioned_attributes(schema_version: str, **values: Any) -> str:
    return canonical_json({"attribute_schema_version": schema_version, **values})
