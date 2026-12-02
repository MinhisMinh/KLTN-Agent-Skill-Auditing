from __future__ import annotations

import json

import pyarrow as pa
import pyarrow.parquet as pq

from auditor.ioc.contracts import IOC_SCHEMA, VT_SCHEMA
from auditor.ioc.extraction import extract_text
from auditor.ioc.graph import build_graph_delta
from auditor.ioc.validation import validate_graph_delta
from auditor.ioc.vt import VTClient


def test_graph_delta_is_deduplicated_and_detects_orphan(tmp_path):
    rows = extract_text("case_00001", "main.py", b'x="https://example.org/a"\n')
    ioc_path = tmp_path / "iocs.parquet"
    pq.write_table(pa.Table.from_pylist(rows, schema=IOC_SCHEMA), ioc_path)
    graph = tmp_path / "graph"
    manifest = build_graph_delta(ioc_path, graph)
    assert manifest["fusion_status"] == "DELTA_ONLY" and validate_graph_delta(graph)["valid"]
    edges = pq.read_table(graph / "ioc_graph_edges.parquet").to_pylist()
    edges[0]["source_id"] = "missing"
    pq.write_table(pa.Table.from_pylist(edges, schema=pq.read_schema(graph / "ioc_graph_edges.parquet")), graph / "ioc_graph_edges.parquet")
    result = validate_graph_delta(graph)
    assert not result["valid"] and any(error.startswith("ORPHAN_EDGE_SOURCE") for error in result["errors"])


def test_graph_delta_only_publishes_actual_vt_report_evidence(tmp_path):
    rows = extract_text("case_00001", "main.py", b'x="https://example.org/a"\n')
    ioc_path = tmp_path / "iocs.parquet"
    pq.write_table(pa.Table.from_pylist(rows, schema=IOC_SCHEMA), ioc_path)
    vt_rows = []
    for index, row in enumerate(rows):
        status = "FOUND" if index == 0 else "SKIPPED_UNSUPPORTED_TYPE"
        vt_rows.append(VTClient._empty(row["ioc_id"], status, "MISS", []))
    vt_path = tmp_path / "vt.parquet"
    pq.write_table(pa.Table.from_pylist(vt_rows, schema=VT_SCHEMA), vt_path)
    graph = tmp_path / "graph"
    build_graph_delta(ioc_path, graph, vt_path)
    nodes = pq.read_table(graph / "ioc_graph_nodes.parquet").to_pylist()
    reports = [row for row in nodes if row["node_type"] == "ThreatIntelReport"]
    assert len(reports) == 1
    assert json.loads(reports[0]["attributes_json"])["lookup_status"] == "FOUND"

