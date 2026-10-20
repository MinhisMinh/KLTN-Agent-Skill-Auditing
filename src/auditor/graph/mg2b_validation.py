"""Schema, provenance, topology, and leakage validation for MG2B."""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from .contracts import EDGE_SCHEMA, FORBIDDEN_FIELDS, EdgeType, ProvenanceLevel
from .mg2_contracts import OPERATION_SCHEMA
from .mg2_dataflow import SINK_TYPES, SOURCE_TYPES
from .mg2b_contracts import DATAFLOW_COVERAGE_COLUMNS, DATAFLOW_SCHEMA, FlowKind, FlowStatus, MG2B_SCHEMA_VERSION
from .p1_adapter import sha256_file


def _forbidden_count(value: Any) -> int:
    if isinstance(value, dict):
        return sum(int(str(key).casefold() in FORBIDDEN_FIELDS) + _forbidden_count(item) for key, item in value.items())
    if isinstance(value, list):
        return sum(_forbidden_count(item) for item in value)
    return 0


def validate_dataflow_rows(flows: list[dict[str, Any]], edges: list[dict[str, Any]], operations: list[dict[str, Any]]) -> dict[str, Any]:
    errors: list[str] = []
    operation_by_id = {str(row["operation_id"]): row for row in operations}
    flow_ids = [str(row["flow_id"]) for row in flows]
    edge_ids = [str(row["edge_id"]) for row in edges]
    duplicate_flows = len(flow_ids) - len(set(flow_ids))
    duplicate_edges = len(edge_ids) - len(set(edge_ids))
    if duplicate_flows: errors.append(f"duplicate flow IDs: {duplicate_flows}")
    if duplicate_edges: errors.append(f"duplicate dataflow edge IDs: {duplicate_edges}")
    allowed_status = {item.value for item in FlowStatus}
    allowed_kinds = {item.value for item in FlowKind}
    invalid_flow_count = 0
    cross_case_count = 0
    forbidden_count = 0
    for row in flows:
        source = operation_by_id.get(str(row["source_operation_id"]))
        sink = operation_by_id.get(str(row["sink_operation_id"]))
        if source is not None and sink is not None and not (source["case_id"] == sink["case_id"] == row["case_id"]):
            cross_case_count += 1
        if (
            source is None or sink is None
            or source["case_id"] != row["case_id"] or sink["case_id"] != row["case_id"]
            or source["relative_path"] != sink["relative_path"]
            or source["operation_type"] not in SOURCE_TYPES
            or sink["operation_type"] not in SINK_TYPES
            or row["flow_status"] not in allowed_status
            or row["flow_kind"] not in allowed_kinds
            or row["schema_version"] != MG2B_SCHEMA_VERSION
            or source["line_start"] > sink["line_end"]
        ):
            invalid_flow_count += 1
        for field in ("supporting_ast_entity_ids", "supporting_evidence_refs", "limitations"):
            try:
                value = json.loads(str(row[field]))
            except (TypeError, ValueError, json.JSONDecodeError):
                invalid_flow_count += 1
                continue
            if not isinstance(value, list):
                invalid_flow_count += 1
            forbidden_count += _forbidden_count(value)
        for field in ("source_span", "sink_span"):
            try:
                value = json.loads(str(row[field]))
            except (TypeError, ValueError, json.JSONDecodeError):
                invalid_flow_count += 1
                continue
            if not isinstance(value, dict): invalid_flow_count += 1
            forbidden_count += _forbidden_count(value)
    if invalid_flow_count: errors.append(f"invalid dataflow rows: {invalid_flow_count}")
    if cross_case_count: errors.append(f"cross-case flows: {cross_case_count}")

    flow_by_id = {str(row["flow_id"]): row for row in flows}
    ownership = Counter()
    invalid_edge_count = 0
    for edge in edges:
        try:
            attributes = json.loads(str(edge["attributes_json"]))
        except (TypeError, ValueError, json.JSONDecodeError):
            invalid_edge_count += 1; continue
        forbidden_count += _forbidden_count(attributes)
        flow_id = attributes.get("flow_id")
        flow = flow_by_id.get(str(flow_id))
        if (
            flow is None
            or edge["edge_type"] != EdgeType.STATIC_DATA_DEPENDENCY.value
            or edge["provenance_level"] != ProvenanceLevel.STATIC_DATAFLOW.value
            or edge["case_id"] != flow["case_id"]
            or edge["source_node_id"] != flow["source_operation_id"]
            or edge["target_node_id"] != flow["sink_operation_id"]
            or edge["evidence_ref"] != f"mg2b:flow:{flow_id}"
        ):
            invalid_edge_count += 1
        ownership[str(flow_id)] += 1
    invalid_edge_count += sum(ownership[flow_id] != 1 for flow_id in flow_by_id)
    if invalid_edge_count: errors.append(f"invalid dataflow edges: {invalid_edge_count}")
    if len(edges) != len(flows): errors.append("flow and edge counts disagree")
    if forbidden_count: errors.append(f"prohibited metadata fields: {forbidden_count}")
    return {
        "schema_version": MG2B_SCHEMA_VERSION,
        "status": "valid" if not errors else "invalid",
        "flow_count": len(flows),
        "flow_status_counts": dict(sorted(Counter(str(row["flow_status"]) for row in flows).items())),
        "flow_kind_counts": dict(sorted(Counter(str(row["flow_kind"]) for row in flows).items())),
        "delta_edge_count": len(edges),
        "duplicate_flow_id_count": duplicate_flows,
        "duplicate_edge_id_count": duplicate_edges,
        "invalid_flow_count": invalid_flow_count,
        "invalid_edge_count": invalid_edge_count,
        "cross_case_flow_count": cross_case_count,
        "forbidden_field_occurrence_count": forbidden_count,
        "errors": errors,
    }


def validate_mg2b_directory(output_dir: Path, mg2a_dir: Path | None = None) -> dict[str, Any]:
    output_dir = output_dir.expanduser().resolve()
    required = {name: output_dir / name for name in ("dataflow_candidates.parquet", "dataflow_edges.parquet", "dataflow_coverage.csv", "dataflow_manifest.json", "dataflow_validation.json")}
    missing = [str(path) for path in required.values() if not path.is_file()]
    if missing: raise FileNotFoundError("Missing MG2B artifacts: " + ", ".join(missing))
    if pq.ParquetFile(required["dataflow_candidates.parquet"]).schema_arrow.names != DATAFLOW_SCHEMA.names:
        raise ValueError("dataflow_candidates.parquet does not match MG2B schema")
    if pq.ParquetFile(required["dataflow_edges.parquet"]).schema_arrow.names != EDGE_SCHEMA.names:
        raise ValueError("dataflow_edges.parquet does not match graph edge schema")
    manifest = json.loads(required["dataflow_manifest.json"].read_text(encoding="utf-8"))
    if manifest.get("schema_version") != MG2B_SCHEMA_VERSION: raise ValueError("Unsupported MG2B schema version")
    resolved_mg2a = (mg2a_dir or Path(manifest["input_directories"]["mg2a_operations"])).expanduser().resolve()
    operations_path = resolved_mg2a / "operations.parquet"
    if pq.ParquetFile(operations_path).schema_arrow.names != OPERATION_SCHEMA.names: raise ValueError("MG2A operations schema mismatch")
    if sha256_file(operations_path) != manifest["source_artifacts"]["mg2a_operations"]["sha256"]: raise ValueError("MG2A operations hash mismatch")
    expected_outputs = {"dataflow_candidates.parquet", "dataflow_edges.parquet", "dataflow_coverage.csv"}
    output_artifacts = manifest.get("output_artifacts", {})
    if set(output_artifacts) != expected_outputs: raise ValueError("MG2B manifest output_artifacts are incomplete")
    for name, metadata in output_artifacts.items():
        path = output_dir / name
        if sha256_file(path) != metadata.get("sha256") or path.stat().st_size != metadata.get("size_bytes"):
            raise ValueError(f"MG2B output artifact hash/size mismatch: {name}")
    flows = pq.read_table(required["dataflow_candidates.parquet"]).to_pylist()
    edges = pq.read_table(required["dataflow_edges.parquet"]).to_pylist()
    operations = pq.read_table(operations_path).to_pylist()
    report = validate_dataflow_rows(flows, edges, operations)
    with required["dataflow_coverage.csv"].open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != list(DATAFLOW_COVERAGE_COLUMNS): report["errors"].append("dataflow coverage schema mismatch")
        coverage = list(reader)
    if len(coverage) != manifest.get("run_options", {}).get("selected_case_count"): report["errors"].append("dataflow coverage row count mismatch")
    if manifest.get("contains_runtime_behavior") is not False or manifest.get("contains_malicious_labels") is not False or manifest.get("contains_predicted_risk_edges") is not False:
        report["errors"].append("MG2B manifest must deny runtime, malicious-label, and risk-edge claims")
    if manifest.get("supports_static_dataflow_edges") is not True or manifest.get("contains_static_dataflow_edges") is not bool(flows):
        report["errors"].append("MG2B manifest static-dataflow declarations disagree with artifacts")
    manifest_forbidden = _forbidden_count(manifest)
    if manifest_forbidden:
        report["forbidden_field_occurrence_count"] += manifest_forbidden; report["errors"].append(f"prohibited metadata fields in manifest: {manifest_forbidden}")
    stored = json.loads(required["dataflow_validation.json"].read_text(encoding="utf-8"))
    if stored.get("status") != "valid": report["errors"].append("stored dataflow validation is not valid")
    report["status"] = "valid" if not report["errors"] else "invalid"
    if report["errors"]: raise ValueError("MG2B validation failed: " + "; ".join(report["errors"]))
    return report
