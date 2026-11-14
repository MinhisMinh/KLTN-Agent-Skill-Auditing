"""Independent artifact and foreign-key validators."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pyarrow.parquet as pq

from .contracts import GRAPH_EDGE_SCHEMA, GRAPH_NODE_SCHEMA, IOC_SCHEMA, VT_SCHEMA
from .util import sha256_file, write_json
from .trace import TraceWriter


def validate_extraction(run_dir: Path, mg2_dir: Path | None = None) -> dict:
    errors: list[str] = []
    manifest_path, records_path = run_dir / "manifest.json", run_dir / "ioc_records.parquet"
    if not manifest_path.is_file() or not records_path.is_file():
        raise ValueError("manifest.json and ioc_records.parquet are required")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if pq.ParquetFile(records_path).schema_arrow != IOC_SCHEMA:
        errors.append("IOC_SCHEMA_MISMATCH")
    rows = pq.read_table(records_path).to_pylist()
    if len({row["ioc_id"] for row in rows}) != len(rows):
        errors.append("DUPLICATE_IOC_ID")
    inventory = {(row["case_id"], row["relative_path"]): row for row in json.loads((run_dir / "source_inventory.json").read_text(encoding="utf-8"))}
    for row in rows:
        source = inventory.get((row["case_id"], row["relative_path"]))
        if not source or source["sha256"] != row["source_sha256"]:
            errors.append(f"SOURCE_SHA256_MISMATCH:{row['ioc_id']}")
        if not (row["line_start"] > 0 and row["line_end"] >= row["line_start"] and row["column_start"] >= 0 and row["column_end"] >= 0):
            errors.append(f"INVALID_SOURCE_SPAN:{row['ioc_id']}")
        if row["observation_status"] == "RUNTIME_OBSERVED":
            errors.append(f"STATIC_RUNTIME_STATUS_FORBIDDEN:{row['ioc_id']}")
    if mg2_dir:
        operations_path, flows_path = mg2_dir / "unified_operations.parquet", mg2_dir / "unified_flows.parquet"
        operations = {row["operation_id"]: row for row in pq.read_table(operations_path).to_pylist()} if operations_path.is_file() else {}
        flows = {row["flow_id"]: row for row in pq.read_table(flows_path).to_pylist()} if flows_path.is_file() else {}
        for row in rows:
            if row["operation_id"]:
                op = operations.get(row["operation_id"])
                if not op or op["case_id"] != row["case_id"] or op["relative_path"] != row["relative_path"]:
                    errors.append(f"INVALID_OPERATION_FK:{row['ioc_id']}")
            if row["flow_id"]:
                flow = flows.get(row["flow_id"])
                if not flow or flow["case_id"] != row["case_id"] or flow["relative_path"] != row["relative_path"]:
                    errors.append(f"INVALID_FLOW_FK:{row['ioc_id']}")
    expected = manifest.get("output_artifacts", {}).get("ioc_records.parquet", {}).get("sha256")
    if expected and expected != sha256_file(records_path):
        errors.append("IOC_ARTIFACT_HASH_MISMATCH")
    result = {"valid": not errors, "errors": sorted(set(errors)), "record_count": len(rows), "schema": "ioc_extraction_validation_v1"}
    write_json(run_dir / "extraction_validation.json", result)
    TraceWriter(run_dir / "pipeline_events.jsonl", manifest.get("run_id", run_dir.name)).emit("VALIDATION_COMPLETED", "VALIDATE", "SUCCEEDED" if result["valid"] else "FAILED", output_artifact=str(run_dir / "extraction_validation.json"), details={"error_count": len(result["errors"])})
    manifest["validation_status"] = "valid" if result["valid"] else "invalid"
    manifest.setdefault("output_artifacts", {})["pipeline_events.jsonl"] = {"sha256": sha256_file(run_dir / "pipeline_events.jsonl"), "size_bytes": (run_dir / "pipeline_events.jsonl").stat().st_size}
    manifest["output_artifacts"]["extraction_validation.json"] = {"sha256": sha256_file(run_dir / "extraction_validation.json"), "size_bytes": (run_dir / "extraction_validation.json").stat().st_size}
    write_json(manifest_path, manifest)
    return result


def validate_enrichment(run_dir: Path, ioc_path: Path) -> dict:
    errors: list[str] = []
    path = run_dir / "vt_enrichment.parquet"
    if pq.ParquetFile(path).schema_arrow != VT_SCHEMA:
        errors.append("VT_SCHEMA_MISMATCH")
    valid_iocs = set(pq.read_table(ioc_path, columns=["ioc_id"])["ioc_id"].to_pylist())
    rows = pq.read_table(path).to_pylist()
    if any(row["ioc_id"] not in valid_iocs for row in rows):
        errors.append("ORPHAN_VT_IOC")
    text = (run_dir / "vt_manifest.json").read_text(encoding="utf-8") + ((run_dir / "pipeline_events.jsonl").read_text(encoding="utf-8") if (run_dir / "pipeline_events.jsonl").is_file() else "")
    if re.search(r'(?i)"x-apikey"\s*:', text):
        errors.append("POSSIBLE_API_KEY_LEAK")
    result = {"valid": not errors, "errors": errors, "record_count": len(rows), "schema": "vt_enrichment_validation_v1"}
    write_json(run_dir / "enrichment_validation.json", result)
    manifest_path = run_dir / "vt_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    TraceWriter(run_dir / "pipeline_events.jsonl", manifest.get("run_id", run_dir.name)).emit("VALIDATION_COMPLETED", "VALIDATE", "SUCCEEDED" if result["valid"] else "FAILED", output_artifact=str(run_dir / "enrichment_validation.json"), details={"error_count": len(errors)})
    manifest["validation_status"] = "valid" if result["valid"] else "invalid"
    manifest["output_artifacts"] = {
        "vt_enrichment.parquet": {"sha256": sha256_file(path), "size_bytes": path.stat().st_size},
        "pipeline_events.jsonl": {"sha256": sha256_file(run_dir / "pipeline_events.jsonl"), "size_bytes": (run_dir / "pipeline_events.jsonl").stat().st_size},
        "enrichment_validation.json": {"sha256": sha256_file(run_dir / "enrichment_validation.json"), "size_bytes": (run_dir / "enrichment_validation.json").stat().st_size},
    }
    write_json(manifest_path, manifest)
    return result


def validate_graph_delta(run_dir: Path, mg2_dir: Path | None = None) -> dict:
    errors: list[str] = []
    nodes = pq.read_table(run_dir / "ioc_graph_nodes.parquet")
    edges = pq.read_table(run_dir / "ioc_graph_edges.parquet")
    if nodes.schema != GRAPH_NODE_SCHEMA: errors.append("GRAPH_NODE_SCHEMA_MISMATCH")
    if edges.schema != GRAPH_EDGE_SCHEMA: errors.append("GRAPH_EDGE_SCHEMA_MISMATCH")
    node_rows, edge_rows = nodes.to_pylist(), edges.to_pylist()
    node_ids = {row["node_id"] for row in node_rows}
    if len(node_ids) != len(node_rows): errors.append("DUPLICATE_NODE_ID")
    if len({row["edge_id"] for row in edge_rows}) != len(edge_rows): errors.append("DUPLICATE_EDGE_ID")
    external_ids: set[str] = set()
    if mg2_dir:
        for filename, field in (("unified_operations.parquet", "operation_id"), ("unified_flows.parquet", "flow_id")):
            path = mg2_dir / filename
            if path.is_file(): external_ids.update(pq.read_table(path, columns=[field])[field].to_pylist())
    for edge in edge_rows:
        if edge["source_id"] not in node_ids and edge["source_id"] not in external_ids:
            errors.append(f"ORPHAN_EDGE_SOURCE:{edge['edge_id']}")
        if edge["target_id"] not in node_ids and edge["target_id"] not in external_ids:
            errors.append(f"ORPHAN_EDGE_TARGET:{edge['edge_id']}")
    result = {"valid": not errors, "errors": sorted(set(errors)), "node_count": len(node_rows), "edge_count": len(edge_rows), "schema": "ioc_graph_delta_validation_v1"}
    write_json(run_dir / "graph_delta_validation.json", result)
    return result

