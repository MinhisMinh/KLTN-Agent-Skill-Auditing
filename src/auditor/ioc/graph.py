"""Build a non-mutating IOC/ThreatIntel graph delta."""
from __future__ import annotations

import json
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from .contracts import GRAPH_EDGE_SCHEMA, GRAPH_NODE_SCHEMA, GRAPH_SCHEMA_VERSION
from .util import sha256_file, stable_id, write_json


def build_graph_delta(ioc_path: Path, output_dir: Path, vt_path: Path | None = None) -> dict:
    output_dir.mkdir(parents=True, exist_ok=False)
    iocs = pq.read_table(ioc_path).to_pylist()
    vt_rows = pq.read_table(vt_path).to_pylist() if vt_path else []
    vt_by_ioc = {row["ioc_id"]: row for row in vt_rows}
    nodes: list[dict] = []
    edges: list[dict] = []
    for row in iocs:
        ioc_node = "node_" + row["ioc_id"]
        observation = stable_id("obs", row["ioc_id"], row["evidence_ref"])
        common = {"case_id": row["case_id"], "schema_version": GRAPH_SCHEMA_VERSION}
        nodes.append({"node_id": ioc_node, "node_type": "IOC", "source_record_id": row["ioc_id"],
                      "attributes_json": json.dumps({"ioc_type": row["ioc_type"], "normalized_value": row["normalized_value"], "observation_status": row["observation_status"]}, sort_keys=True), **common})
        nodes.append({"node_id": observation, "node_type": "IOCObservation", "source_record_id": row["ioc_id"],
                      "attributes_json": json.dumps({"relative_path": row["relative_path"], "line_start": row["line_start"], "line_end": row["line_end"], "static_only": True}, sort_keys=True), **common})
        file_node = stable_id("file_ref", row["case_id"], row["relative_path"], row["source_sha256"])
        nodes.append({"node_id": file_node, "node_type": "FileReference", "source_record_id": row["evidence_ref"],
                      "attributes_json": json.dumps({"relative_path": row["relative_path"], "source_sha256": row["source_sha256"]}, sort_keys=True), **common})
        edges.append(_edge(row, "FILE_CONTAINS_IOC", file_node, observation))
        edges.append(_edge(row, "OBSERVATION_IDENTIFIES_IOC", observation, ioc_node))
        if row["operation_id"]:
            edges.append(_edge(row, "OPERATION_REFERENCES_IOC", row["operation_id"], ioc_node))
        if row["flow_id"]:
            edges.append(_edge(row, "FLOW_ASSOCIATED_WITH_IOC", row["flow_id"], ioc_node))
        vt = vt_by_ioc.get(row["ioc_id"])
        # Only an actual provider report response is threat-intelligence
        # evidence. Privacy skips, unsupported types and provider errors remain
        # in enrichment artifacts/trace but must not become VT report nodes.
        if vt and vt["lookup_status"] in {"FOUND", "NOT_FOUND"}:
            report_node = stable_id("ti", "virustotal", row["ioc_id"], vt["provider_report_id"] or vt["lookup_status"])
            attrs = {key: vt[key] for key in ("provider", "lookup_status", "malicious_count", "suspicious_count", "harmless_count", "undetected_count", "reputation", "provider_report_id")}
            attrs["not_runtime_evidence"] = True
            attrs["not_skill_label"] = True
            nodes.append({"node_id": report_node, "node_type": "ThreatIntelReport", "source_record_id": row["ioc_id"], "attributes_json": json.dumps(attrs, sort_keys=True), **common})
            edges.append(_edge(row, "IOC_HAS_THREAT_INTEL", ioc_node, report_node))
    node_map = {row["node_id"]: row for row in nodes}
    edge_map = {row["edge_id"]: row for row in edges}
    node_rows, edge_rows = sorted(node_map.values(), key=lambda row: row["node_id"]), sorted(edge_map.values(), key=lambda row: row["edge_id"])
    pq.write_table(pa.Table.from_pylist(node_rows, schema=GRAPH_NODE_SCHEMA), output_dir / "ioc_graph_nodes.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(edge_rows, schema=GRAPH_EDGE_SCHEMA), output_dir / "ioc_graph_edges.parquet", compression="zstd")
    manifest = {"schema_version": GRAPH_SCHEMA_VERSION, "node_count": len(node_rows), "edge_count": len(edge_rows),
                "input_ioc_sha256": sha256_file(ioc_path), "input_vt_sha256": sha256_file(vt_path) if vt_path else None,
                "contains_runtime_behavior": False, "contains_risk_prediction": False, "fusion_status": "DELTA_ONLY",
                "validation_status": "pending_independent_validation"}
    write_json(output_dir / "graph_delta_manifest.json", manifest)
    return manifest


def _edge(row: dict, edge_type: str, source: str, target: str) -> dict:
    return {"edge_id": stable_id("edge", edge_type, source, target, row["evidence_ref"]), "edge_type": edge_type,
            "case_id": row["case_id"], "source_id": source, "target_id": target,
            "evidence_ref": row["evidence_ref"], "schema_version": GRAPH_SCHEMA_VERSION}

