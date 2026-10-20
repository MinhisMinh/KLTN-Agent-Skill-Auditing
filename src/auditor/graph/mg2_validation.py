"""Validation for compact MG2A operation and graph-delta artifacts."""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from .contracts import EDGE_SCHEMA, FORBIDDEN_FIELDS, NODE_SCHEMA, EdgeType, NodeType, ProvenanceLevel
from .mg2_contracts import (
    AnalysisStatus,
    MG2A_CATALOG_VERSION,
    MG2A_SCHEMA_VERSION,
    OPERATION_COVERAGE_COLUMNS,
    OPERATION_SCHEMA,
    OperationType,
    ResolutionStatus,
)
from .p1_adapter import sha256_file


def _forbidden_count(value: Any) -> int:
    if isinstance(value, dict):
        return sum(int(str(key).casefold() in FORBIDDEN_FIELDS) + _forbidden_count(item) for key, item in value.items())
    if isinstance(value, list):
        return sum(_forbidden_count(item) for item in value)
    return 0


def validate_operation_rows(
    operations: list[dict[str, Any]],
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    mg1_call_cases: dict[str, str],
) -> dict[str, Any]:
    errors: list[str] = []
    operation_ids = [str(row["operation_id"]) for row in operations]
    node_ids = [str(row["node_id"]) for row in nodes]
    edge_ids = [str(row["edge_id"]) for row in edges]
    duplicate_operations = len(operation_ids) - len(set(operation_ids))
    duplicate_nodes = len(node_ids) - len(set(node_ids))
    duplicate_edges = len(edge_ids) - len(set(edge_ids))
    if duplicate_operations:
        errors.append(f"duplicate operation IDs: {duplicate_operations}")
    if duplicate_nodes:
        errors.append(f"duplicate delta node IDs: {duplicate_nodes}")
    if duplicate_edges:
        errors.append(f"duplicate delta edge IDs: {duplicate_edges}")

    allowed_types = {item.value for item in OperationType}
    allowed_resolution = {item.value for item in ResolutionStatus}
    allowed_analysis = {item.value for item in AnalysisStatus}
    operation_by_id = {str(row["operation_id"]): row for row in operations}
    node_by_id = {str(row["node_id"]): row for row in nodes}
    invalid_operation_count = 0
    forbidden_count = 0
    for row in operations:
        if (
            row["operation_type"] not in allowed_types
            or row["resolution_status"] not in allowed_resolution
            or row["analysis_status"] not in allowed_analysis
            or row["catalog_version"] != MG2A_CATALOG_VERSION
            or row["line_start"] < 1
            or row["line_end"] < row["line_start"]
            or mg1_call_cases.get(str(row["ast_entity_id"])) != row["case_id"]
        ):
            invalid_operation_count += 1
        try:
            summary = json.loads(str(row["argument_summary"]))
        except (TypeError, ValueError, json.JSONDecodeError):
            invalid_operation_count += 1
        else:
            forbidden_count += _forbidden_count(summary)
    if invalid_operation_count:
        errors.append(f"invalid operation rows: {invalid_operation_count}")

    operation_node_count = 0
    for row in nodes:
        operation = operation_by_id.get(str(row["node_id"]))
        if (
            row["node_type"] != NodeType.OPERATION.value
            or operation is None
            or row["case_id"] != operation["case_id"]
            or row["relative_path"] != operation["relative_path"]
            or row["evidence_ref"] != operation["evidence_ref"]
        ):
            errors.append("delta contains a non-operation or uncontracted node")
            break
        operation_node_count += 1
        try:
            attributes = json.loads(str(row["attributes_json"]))
        except (TypeError, ValueError, json.JSONDecodeError):
            errors.append("delta node has malformed attributes_json")
            break
        forbidden_count += _forbidden_count(attributes)

    ownership = Counter()
    invalid_edge_count = 0
    cross_case_count = 0
    for row in edges:
        target = node_by_id.get(str(row["target_node_id"]))
        operation = operation_by_id.get(str(row["target_node_id"]))
        source_case = mg1_call_cases.get(str(row["source_node_id"]))
        if target is not None and (source_case != target["case_id"] or target["case_id"] != row["case_id"]):
            cross_case_count += 1
        if (
            row["edge_type"] != EdgeType.AST_REPRESENTS_OPERATION.value
            or row["provenance_level"] != ProvenanceLevel.STATIC_OPERATION.value
            or target is None
            or target["case_id"] != row["case_id"]
            or source_case != row["case_id"]
            or operation is None
            or row["source_node_id"] != operation["ast_entity_id"]
            or row["evidence_ref"] != operation["evidence_ref"]
        ):
            invalid_edge_count += 1
        ownership[str(row["target_node_id"])] += 1
        try:
            attributes = json.loads(str(row["attributes_json"]))
        except (TypeError, ValueError, json.JSONDecodeError):
            invalid_edge_count += 1
        else:
            forbidden_count += _forbidden_count(attributes)
    invalid_edge_count += sum(ownership[node_id] != 1 for node_id in node_by_id)
    if invalid_edge_count:
        errors.append(f"invalid operation edges: {invalid_edge_count}")
    if len(operations) != operation_node_count or len(operations) != len(edges):
        errors.append("operation/table delta counts disagree")
    if forbidden_count:
        errors.append(f"prohibited metadata fields: {forbidden_count}")
    return {
        "schema_version": MG2A_SCHEMA_VERSION,
        "status": "valid" if not errors else "invalid",
        "operation_count": len(operations),
        "operation_counts_by_type": dict(sorted(Counter(str(row["operation_type"]) for row in operations).items())),
        "resolution_status_counts": dict(sorted(Counter(str(row["resolution_status"]) for row in operations).items())),
        "analysis_status_counts": dict(sorted(Counter(str(row["analysis_status"]) for row in operations).items())),
        "delta_node_count": len(nodes),
        "delta_edge_count": len(edges),
        "duplicate_operation_id_count": duplicate_operations,
        "duplicate_node_id_count": duplicate_nodes,
        "duplicate_edge_id_count": duplicate_edges,
        "invalid_operation_count": invalid_operation_count,
        "invalid_edge_count": invalid_edge_count,
        "cross_case_edge_count": cross_case_count,
        "forbidden_field_occurrence_count": forbidden_count,
        "errors": errors,
    }


def _schema(path: Path) -> list[str]:
    return pq.ParquetFile(path).schema_arrow.names


def _load_mg1_call_cases(mg1_dir: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    parquet = pq.ParquetFile(mg1_dir / "graph_nodes.parquet")
    for batch in parquet.iter_batches(columns=["node_id", "case_id", "node_type", "attributes_json"], batch_size=65536):
        for row in batch.to_pylist():
            if row["node_type"] != NodeType.AST_ENTITY.value:
                continue
            try:
                attributes = json.loads(row["attributes_json"])
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if attributes.get("ast_kind") == "Call":
                result[str(row["node_id"])] = str(row["case_id"])
    return result


def validate_mg2a_directory(output_dir: Path, mg1_dir: Path | None = None) -> dict[str, Any]:
    output_dir = output_dir.expanduser().resolve()
    required = {
        "operations": output_dir / "operations.parquet",
        "nodes": output_dir / "operation_nodes.parquet",
        "edges": output_dir / "operation_edges.parquet",
        "coverage": output_dir / "operation_coverage.csv",
        "manifest": output_dir / "operation_manifest.json",
        "validation": output_dir / "operation_validation.json",
    }
    missing = [str(path) for path in required.values() if not path.is_file()]
    if missing:
        raise FileNotFoundError("Missing MG2A artifacts: " + ", ".join(missing))
    if _schema(required["operations"]) != OPERATION_SCHEMA.names:
        raise ValueError("operations.parquet does not match the MG2A schema")
    if _schema(required["nodes"]) != NODE_SCHEMA.names or _schema(required["edges"]) != EDGE_SCHEMA.names:
        raise ValueError("MG2A graph delta does not match graph schemas")
    manifest = json.loads(required["manifest"].read_text(encoding="utf-8"))
    if manifest.get("schema_version") != MG2A_SCHEMA_VERSION:
        raise ValueError("Unsupported MG2A schema version")
    resolved_mg1 = (mg1_dir or Path(manifest["input_directories"]["mg1_graph"])).expanduser().resolve()
    if sha256_file(resolved_mg1 / "graph_nodes.parquet") != manifest["source_artifacts"]["mg1_graph_nodes"]["sha256"]:
        raise ValueError("MG1 node artifact hash does not match the MG2A manifest")
    expected_output_names = {"operations.parquet", "operation_nodes.parquet", "operation_edges.parquet", "operation_coverage.csv"}
    output_artifacts = manifest.get("output_artifacts", {})
    if set(output_artifacts) != expected_output_names:
        raise ValueError("MG2A manifest output_artifacts are incomplete")
    for name, metadata in output_artifacts.items():
        path = output_dir / name
        if not path.is_file() or sha256_file(path) != metadata.get("sha256") or path.stat().st_size != metadata.get("size_bytes"):
            raise ValueError(f"MG2A output artifact hash/size mismatch: {name}")
    operations = pq.read_table(required["operations"]).to_pylist()
    nodes = pq.read_table(required["nodes"]).to_pylist()
    edges = pq.read_table(required["edges"]).to_pylist()
    report = validate_operation_rows(operations, nodes, edges, _load_mg1_call_cases(resolved_mg1))
    with required["coverage"].open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != list(OPERATION_COVERAGE_COLUMNS):
            report["errors"].append("operation_coverage.csv does not match coverage schema")
        coverage = list(reader)
    if len(coverage) != manifest.get("run_options", {}).get("selected_case_count"):
        report["errors"].append("operation coverage row count does not match selected cases")
    if manifest.get("contains_behavioral_dataflow_edges") is not False or manifest.get("contains_predicted_risk_edges") is not False:
        report["errors"].append("MG2A manifest must deny behavioral dataflow and predicted risk edges")
    manifest_forbidden = _forbidden_count(manifest)
    if manifest_forbidden:
        report["forbidden_field_occurrence_count"] += manifest_forbidden
        report["errors"].append(f"prohibited metadata fields in manifest: {manifest_forbidden}")
    stored = json.loads(required["validation"].read_text(encoding="utf-8"))
    if stored.get("status") != "valid":
        report["errors"].append("stored operation_validation.json is not valid")
    report["status"] = "valid" if not report["errors"] else "invalid"
    if report["errors"]:
        raise ValueError("MG2A validation failed: " + "; ".join(report["errors"]))
    return report
