"""Validation for the MG2A multilingual v2 non-Python operation delta."""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from .contracts import EDGE_SCHEMA, FORBIDDEN_FIELDS, NODE_SCHEMA, EdgeType, NodeType, ProvenanceLevel
from .mg1_multilang_validation import validate_mg1_multilang_directory
from .mg2_validation import validate_mg2a_directory
from .mg2a_multilang_contracts import (
    CASE_OPERATION_COVERAGE_COLUMNS,
    CATALOG_RULE_COVERAGE_COLUMNS,
    DISTRIBUTION_COLUMNS,
    LANGUAGE_OPERATION_COVERAGE_COLUMNS,
    MG2A_MULTILANG_CATALOG_VERSION,
    MG2A_MULTILANG_SCHEMA_VERSION,
    MULTILANG_OPERATION_SCHEMA,
    OPERATION_COVERAGE_COLUMNS,
    OPERATION_TYPES,
    REVIEW_QUEUE_COLUMNS,
    MultilangAnalysisStatus,
    MultilangResolutionStatus,
)
from .p1_adapter import sha256_file


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} must contain an object")
    return value


def _forbidden_count(value: Any) -> int:
    if isinstance(value, dict):
        return sum(int(str(key).casefold() in FORBIDDEN_FIELDS) + _forbidden_count(item) for key, item in value.items())
    if isinstance(value, list):
        return sum(_forbidden_count(item) for item in value)
    return 0


def _csv(path: Path, columns: tuple[str, ...]) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != list(columns):
            raise ValueError(f"{path.name} does not match its schema")
        return list(reader)


def validate_mg2a_multilang_directory(
    mg2a_dir: Path,
    *,
    mg1_multilang_dir: Path | None = None,
    mg2a_v1_dir: Path | None = None,
    require_stored_validation: bool = True,
) -> dict[str, Any]:
    mg2a_dir = mg2a_dir.expanduser().resolve()
    names = (
        "operations.parquet", "operation_nodes.parquet", "operation_edges.parquet",
        "operation_coverage.csv", "language_operation_coverage.csv", "case_operation_coverage.csv",
        "operation_type_distribution.csv", "resolution_status_distribution.csv",
        "analysis_status_distribution.csv", "catalog_rule_coverage.csv", "operation_review_queue.csv",
        "mg2a_v1_v2_comparison.json", "catalog_manifest.json", "operation_coverage_report.md",
        "operation_manifest.json",
    )
    required = {name: mg2a_dir / name for name in names}
    if require_stored_validation:
        required["operation_validation.json"] = mg2a_dir / "operation_validation.json"
    missing = [str(path) for path in required.values() if not path.is_file()]
    if missing:
        raise FileNotFoundError("missing MG2A multilingual artifacts: " + ", ".join(missing))
    if pq.ParquetFile(required["operations.parquet"]).schema_arrow != MULTILANG_OPERATION_SCHEMA:
        raise ValueError("operations.parquet schema mismatch")
    if pq.ParquetFile(required["operation_nodes.parquet"]).schema_arrow != NODE_SCHEMA:
        raise ValueError("operation_nodes.parquet schema mismatch")
    if pq.ParquetFile(required["operation_edges.parquet"]).schema_arrow != EDGE_SCHEMA:
        raise ValueError("operation_edges.parquet schema mismatch")
    manifest = _load_json(required["operation_manifest.json"])
    if manifest.get("schema_version") != MG2A_MULTILANG_SCHEMA_VERSION:
        raise ValueError("unsupported MG2A multilingual schema")
    if manifest.get("catalog_version") != MG2A_MULTILANG_CATALOG_VERSION:
        raise ValueError("unexpected MG2A multilingual catalog version")
    if mg1_multilang_dir is None:
        mg1_multilang_dir = Path(str(manifest["input_directories"]["mg1_multilang"]))
    if mg2a_v1_dir is None:
        mg2a_v1_dir = Path(str(manifest["input_directories"]["mg2a_python_v1"]))
    mg1_multilang_dir = mg1_multilang_dir.expanduser().resolve()
    mg2a_v1_dir = mg2a_v1_dir.expanduser().resolve()
    mg1_report = validate_mg1_multilang_directory(mg1_multilang_dir)
    v1_report = validate_mg2a_directory(mg2a_v1_dir)
    errors: list[str] = []
    if mg1_report.get("status") != "valid":
        errors.append("MG1 multilingual input is invalid")
    if v1_report.get("status") != "valid":
        errors.append("MG2A Python v1 input is invalid")
    for field in (
        "contains_python_v2_operations", "contains_behavioral_dataflow_edges",
        "contains_predicted_risk_edges", "contains_confirmed_malicious_behavior",
        "mg2b_v1_modified", "mg3_regenerated",
    ):
        if manifest.get(field) is not False:
            errors.append(f"manifest must declare {field}=false")
    if _forbidden_count(manifest):
        errors.append("manifest contains prohibited metadata keys")
    expected_output_artifacts = set(names) - {"operation_manifest.json"}
    if set(manifest.get("output_artifacts", {})) != expected_output_artifacts:
        errors.append("manifest output artifact inventory mismatch")
    for name, metadata in manifest.get("output_artifacts", {}).items():
        path = mg2a_dir / name
        if not path.is_file() or sha256_file(path) != metadata.get("sha256"):
            errors.append(f"output artifact hash mismatch: {name}")
    expected_sources = {
        "mg1_manifest": mg1_multilang_dir / "graph_manifest.json",
        "mg1_graph_nodes": mg1_multilang_dir / "graph_nodes.parquet",
        "mg1_graph_edges": mg1_multilang_dir / "graph_edges.parquet",
        "mg1_callsites": mg1_multilang_dir / "callsites.parquet",
        "mg1_file_coverage": mg1_multilang_dir / "file_coverage.parquet",
        "mg1_validation": mg1_multilang_dir / "mg1_multilang_validation.json",
        "mg1_callsite_contract": mg1_multilang_dir / "mg2a_callsite_contract.json",
        "mg1_parser_registry": mg1_multilang_dir / "parser_registry.json",
        "mg2a_v1_manifest": mg2a_v1_dir / "operation_manifest.json",
        "mg2a_v1_operations": mg2a_v1_dir / "operations.parquet",
    }
    if set(manifest.get("source_artifacts", {})) != set(expected_sources):
        errors.append("manifest source artifact inventory mismatch")
    for name, metadata in manifest.get("source_artifacts", {}).items():
        path_value = metadata.get("path")
        expected_path = expected_sources.get(name)
        if expected_path is None or not expected_path.is_file():
            errors.append(f"missing source artifact: {name}")
        elif not path_value or Path(str(path_value)).expanduser().resolve() != expected_path.resolve():
            errors.append(f"source artifact path mismatch: {name}")
        elif sha256_file(expected_path) != metadata.get("sha256"):
            errors.append(f"source artifact hash mismatch: {name}")

    operations = pq.read_table(required["operations.parquet"]).to_pylist()
    nodes = pq.read_table(required["operation_nodes.parquet"]).to_pylist()
    edges = pq.read_table(required["operation_edges.parquet"]).to_pylist()
    operation_ids = [str(row["operation_id"]) for row in operations]
    duplicate_operations = len(operation_ids) - len(set(operation_ids))
    duplicate_nodes = len(nodes) - len({str(row["node_id"]) for row in nodes})
    duplicate_edges = len(edges) - len({str(row["edge_id"]) for row in edges})
    if duplicate_operations:
        errors.append(f"duplicate operation IDs: {duplicate_operations}")
    if duplicate_nodes:
        errors.append(f"duplicate operation node IDs: {duplicate_nodes}")
    if duplicate_edges:
        errors.append(f"duplicate operation edge IDs: {duplicate_edges}")

    callsite_by_id = {
        str(row["callsite_id"]): row
        for row in pq.read_table(mg1_multilang_dir / "callsites.parquet").to_pylist()
    }
    allowed_resolution = {item.value for item in MultilangResolutionStatus}
    allowed_analysis = {item.value for item in MultilangAnalysisStatus}
    invalid_operations = 0
    forbidden_count = 0
    for row in operations:
        callsite = callsite_by_id.get(str(row["callsite_id"]))
        flags = row["uncertainty_flags"]
        if (
            row["language_id"] not in {"shell", "javascript", "typescript"}
            or row["operation_type"] not in OPERATION_TYPES
            or row["resolution_status"] not in allowed_resolution
            or row["analysis_status"] not in allowed_analysis
            or row["catalog_version"] != MG2A_MULTILANG_CATALOG_VERSION
            or int(row["line_start"]) < 1
            or int(row["line_end"]) < int(row["line_start"])
            or (row["column_start"] is None) != (row["column_end"] is None)
            or (row["column_start"] is not None and (int(row["column_start"]) < 0 or int(row["column_end"]) < 0))
            or not isinstance(flags, list)
            or flags != sorted(set(flags))
            or callsite is None
            or (callsite is not None and not (
                callsite["case_id"] == row["case_id"]
                and callsite["relative_path"] == row["relative_path"]
                and callsite["ast_entity_id"] == row["ast_entity_id"]
                and callsite["language_id"] == row["language_id"]
                and callsite["line_start"] == row["line_start"]
                and callsite["line_end"] == row["line_end"]
                and callsite["column_start"] == row["column_start"]
                and callsite["column_end"] == row["column_end"]
                and callsite["evidence_ref"] == row["evidence_ref"]
                and callsite["syntactic_symbol"] == row["callee_symbol"]
            ))
        ):
            invalid_operations += 1
        forbidden_count += _forbidden_count(row)
    if invalid_operations:
        errors.append(f"invalid operation rows: {invalid_operations}")

    operation_by_id = {str(row["operation_id"]): row for row in operations}
    node_by_id = {str(row["node_id"]): row for row in nodes}
    invalid_nodes = 0
    for node in nodes:
        operation = operation_by_id.get(str(node["node_id"]))
        try:
            attributes = json.loads(str(node["attributes_json"]))
        except (TypeError, ValueError, json.JSONDecodeError):
            invalid_nodes += 1
            continue
        forbidden_count += _forbidden_count(attributes)
        if (
            operation is None
            or node["node_type"] != NodeType.OPERATION.value
            or node["case_id"] != operation["case_id"]
            or node["relative_path"] != operation["relative_path"]
            or node["evidence_ref"] != operation["evidence_ref"]
            or attributes.get("attribute_schema_version") != MG2A_MULTILANG_SCHEMA_VERSION
        ):
            invalid_nodes += 1
    if invalid_nodes:
        errors.append(f"invalid operation nodes: {invalid_nodes}")

    ownership = Counter()
    invalid_edges = 0
    orphan_endpoints = 0
    cross_case_edges = 0
    for edge in edges:
        operation = operation_by_id.get(str(edge["target_node_id"]))
        node = node_by_id.get(str(edge["target_node_id"]))
        callsite = callsite_by_id.get(str(operation["callsite_id"])) if operation else None
        if operation is None or node is None or callsite is None:
            orphan_endpoints += 1
        try:
            edge_attributes = json.loads(str(edge["attributes_json"]))
        except (TypeError, ValueError, json.JSONDecodeError):
            edge_attributes = {}
            invalid_edges += 1
        forbidden_count += _forbidden_count(edge_attributes)
        if operation and callsite and not (edge["case_id"] == operation["case_id"] == callsite["case_id"]):
            cross_case_edges += 1
        if (
            operation is None or node is None or callsite is None
            or edge["edge_type"] != EdgeType.AST_REPRESENTS_OPERATION.value
            or edge["provenance_level"] != ProvenanceLevel.STATIC_OPERATION.value
            or edge["source_node_id"] != operation["ast_entity_id"]
            or edge["target_node_id"] != operation["operation_id"]
            or edge["evidence_ref"] != operation["evidence_ref"]
            or edge_attributes.get("attribute_schema_version") != MG2A_MULTILANG_SCHEMA_VERSION
        ):
            invalid_edges += 1
        ownership[str(edge["target_node_id"])] += 1
    invalid_edges += sum(ownership[operation_id] != 1 for operation_id in operation_ids)
    if invalid_edges:
        errors.append(f"invalid operation edges: {invalid_edges}")
    if cross_case_edges:
        errors.append(f"cross-case operation edges: {cross_case_edges}")
    if forbidden_count:
        errors.append(f"prohibited metadata keys: {forbidden_count}")

    operation_coverage = _csv(required["operation_coverage.csv"], OPERATION_COVERAGE_COLUMNS)
    language_coverage = _csv(required["language_operation_coverage.csv"], LANGUAGE_OPERATION_COVERAGE_COLUMNS)
    case_coverage = _csv(required["case_operation_coverage.csv"], CASE_OPERATION_COVERAGE_COLUMNS)
    type_distribution = _csv(required["operation_type_distribution.csv"], DISTRIBUTION_COLUMNS)
    resolution_distribution = _csv(required["resolution_status_distribution.csv"], DISTRIBUTION_COLUMNS)
    analysis_distribution = _csv(required["analysis_status_distribution.csv"], DISTRIBUTION_COLUMNS)
    catalog_coverage = _csv(required["catalog_rule_coverage.csv"], CATALOG_RULE_COVERAGE_COLUMNS)
    review_queue = _csv(required["operation_review_queue.csv"], REVIEW_QUEUE_COLUMNS)
    target_callsite_count = sum(
        row["language_id"] in {"shell", "javascript", "typescript"}
        for row in callsite_by_id.values()
    )
    catalogued_callsite_count = len({str(row["callsite_id"]) for row in operations})
    if any(
        int(row["catalogued_callsite_count"]) + int(row["not_catalogued_callsite_count"])
        != int(row["callsite_count"])
        for row in operation_coverage
    ):
        errors.append("file coverage catalogued/not-catalogued denominator mismatch")
    if sum(int(row["callsite_count"]) for row in language_coverage) != target_callsite_count:
        errors.append("language coverage callsite total mismatch")
    if sum(int(row["catalogued_callsite_count"]) for row in language_coverage) != catalogued_callsite_count:
        errors.append("language coverage catalogued callsite total mismatch")
    if sum(int(row["operation_count"]) for row in language_coverage) != len(operations):
        errors.append("language coverage operation total mismatch")
    if sum(int(row["count"]) for row in type_distribution) != len(operations):
        errors.append("operation type distribution total mismatch")
    if sum(int(row["count"]) for row in resolution_distribution) != len(operations):
        errors.append("resolution distribution total mismatch")
    if sum(int(row["count"]) for row in analysis_distribution) != len(operations):
        errors.append("analysis distribution total mismatch")
    if sum(int(row["count"]) for row in catalog_coverage) != len(operations):
        errors.append("catalog rule coverage total mismatch")
    if any(row["human_verdict"] or row["reviewer_id"] or row["review_notes"] for row in review_queue):
        errors.append("manual review queue contains pre-filled human fields")
    if len(case_coverage) != int(manifest.get("case_count", -1)):
        errors.append("case coverage count mismatch")
    if manifest.get("artifact_counts") != {
        "operations": len(operations),
        "operation_nodes": len(nodes),
        "operation_edges": len(edges),
        "review_queue": len(review_queue),
    }:
        errors.append("manifest artifact counts mismatch")

    comparison = _load_json(required["mg2a_v1_v2_comparison.json"])
    if (
        comparison.get("python_v1_operation_count") != v1_report.get("operation_count")
        or comparison.get("python_v2_operation_count") != 0
        or comparison.get("new_non_python_operation_count") != len(operations)
        or comparison.get("duplicate_operation_id_count_across_versions") != 0
        or comparison.get("silent_python_concatenation_performed") is not False
    ):
        errors.append("MG2A v1/v2 comparison contract mismatch")
    catalog = _load_json(required["catalog_manifest.json"])
    if catalog.get("catalog_version") != MG2A_MULTILANG_CATALOG_VERSION:
        errors.append("catalog manifest version mismatch")
    if catalog.get("generic_js_method_suffix_matching") is not False:
        errors.append("catalog must disable generic JS suffix matching")
    if require_stored_validation:
        stored = _load_json(required["operation_validation.json"])
        if stored.get("status") != "valid":
            errors.append("stored operation validation is not valid")
        if manifest.get("validation_status") != "valid":
            errors.append("operation manifest validation_status is not valid")

    report = {
        "schema_version": MG2A_MULTILANG_SCHEMA_VERSION,
        "status": "valid" if not errors else "invalid",
        "operation_count": len(operations),
        "delta_node_count": len(nodes),
        "delta_edge_count": len(edges),
        "operation_counts_by_language": dict(sorted(Counter(str(row["language_id"]) for row in operations).items())),
        "operation_counts_by_type": dict(sorted(Counter(str(row["operation_type"]) for row in operations).items())),
        "resolution_status_counts": dict(sorted(Counter(str(row["resolution_status"]) for row in operations).items())),
        "analysis_status_counts": dict(sorted(Counter(str(row["analysis_status"]) for row in operations).items())),
        "duplicate_operation_id_count": duplicate_operations,
        "duplicate_node_id_count": duplicate_nodes,
        "duplicate_edge_id_count": duplicate_edges,
        "invalid_operation_count": invalid_operations,
        "invalid_node_count": invalid_nodes,
        "invalid_edge_count": invalid_edges,
        "orphan_endpoint_count": orphan_endpoints,
        "cross_case_edge_count": cross_case_edges,
        "forbidden_field_occurrence_count": forbidden_count,
        "review_queue_count": len(review_queue),
        "mg1_input_validation_status": mg1_report.get("status"),
        "mg2a_v1_validation_status": v1_report.get("status"),
        "errors": errors,
    }
    if errors:
        raise ValueError("MG2A multilingual validation failed: " + "; ".join(errors))
    return report
