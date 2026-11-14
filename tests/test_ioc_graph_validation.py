from __future__ import annotations

import json

import pyarrow as pa
import pyarrow.parquet as pq

from auditor.ioc.contracts import IOC_SCHEMA
from auditor.ioc.extraction import extract_text
from auditor.ioc.graph import build_graph_delta
from auditor.ioc.validation import validate_graph_delta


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

