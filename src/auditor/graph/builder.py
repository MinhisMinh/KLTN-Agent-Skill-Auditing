"""Deterministic MG0 graph construction from validated P1 derived artifacts."""
from __future__ import annotations

import csv
import json
import os
import platform
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .contracts import (
    COVERAGE_COLUMNS,
    CAPABILITY_CATEGORIES,
    EDGE_SCHEMA,
    GRAPH_SCHEMA_VERSION,
    NODE_SCHEMA,
    TOOL_VERSION,
    EdgeType,
    NodeType,
    ProvenanceLevel,
    KNOWN_STATIC_STATUSES,
    attributes,
    stable_id,
)
from .p1_adapter import P1GraphInput, load_p1_graph_input
from .validation import validate_graph_rows


def _is_within(path: Path, root: Path) -> bool:
    try:
        return os.path.commonpath([os.path.normcase(str(path)), os.path.normcase(str(root))]) == os.path.normcase(str(root))
    except ValueError:
        return False


def _check_output_path(output_dir: Path, protected_dataset_root: Path, p1_dir: Path) -> Path:
    resolved = output_dir.expanduser().resolve()
    protected = protected_dataset_root.expanduser().resolve()
    source = p1_dir.expanduser().resolve()
    if _is_within(resolved, protected):
        raise ValueError(f"Refusing graph output inside protected dataset root: {resolved}")
    if _is_within(resolved, source):
        raise ValueError(f"Refusing graph output inside immutable P1 artifact directory: {resolved}")
    if resolved.exists() and not resolved.is_dir():
        raise FileExistsError(f"Output path exists and is not a directory: {resolved}")
    if resolved.exists() and any(resolved.iterdir()):
        raise FileExistsError(f"Refusing to overwrite non-empty output directory: {resolved}")
    return resolved


def _node(
    node_type: NodeType,
    case_id: str,
    identity: dict[str, Any],
    node_attributes: str,
    relative_path: str | None,
    evidence_ref: str | None,
) -> dict[str, Any]:
    return {
        "node_id": stable_id("node", case_id=case_id, node_type=node_type.value, **identity),
        "case_id": case_id,
        "node_type": node_type.value,
        "relative_path": relative_path,
        "attributes_json": node_attributes,
        "evidence_ref": evidence_ref,
    }


def _edge(
    edge_type: EdgeType,
    case_id: str,
    source_node_id: str,
    target_node_id: str,
    evidence_ref: str,
    provenance_level: ProvenanceLevel,
) -> dict[str, Any]:
    return {
        "edge_id": stable_id(
            "edge",
            case_id=case_id,
            edge_type=edge_type.value,
            source_node_id=source_node_id,
            target_node_id=target_node_id,
            evidence_ref=evidence_ref,
        ),
        "case_id": case_id,
        "source_node_id": source_node_id,
        "target_node_id": target_node_id,
        "edge_type": edge_type.value,
        "evidence_ref": evidence_ref,
        "provenance_level": provenance_level.value,
        "attributes_json": attributes(),
    }


def construct_graph(data: P1GraphInput) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    skill_nodes: dict[str, dict[str, Any]] = {}
    file_nodes: dict[tuple[str, str], dict[str, Any]] = {}
    finding_nodes: dict[str, dict[str, Any]] = {}

    for case in data.cases:
        case_id = str(case["case_id"])
        node = _node(
            NodeType.SKILL,
            case_id,
            {},
            attributes(entity_status="observed_in_p1"),
            None,
            f"p1:case:{case_id}",
        )
        skill_nodes[case_id] = node
        nodes.append(node)

    for file_row in data.files:
        case_id = str(file_row["case_id"])
        relative_path = str(file_row["relative_path"])
        decode_status = file_row.get("decode_status") or "not_available"
        static_status = file_row.get("static_analysis_status") or "not_available"
        node = _node(
            NodeType.FILE,
            case_id,
            {"relative_path": relative_path},
            attributes(
                role=file_row.get("role") or "unknown",
                extension=file_row.get("extension") if file_row.get("extension") is not None else "not_available",
                size_bytes=file_row.get("size_bytes"),
                size_bytes_status="available" if file_row.get("size_bytes") is not None else "not_available",
                decode_status=decode_status,
                static_analysis_status=static_status,
            ),
            relative_path,
            f"p1:file:{case_id}:{relative_path}",
        )
        file_nodes[(case_id, relative_path)] = node
        nodes.append(node)
        edges.append(
            _edge(
                EdgeType.SKILL_CONTAINS_FILE,
                case_id,
                skill_nodes[case_id]["node_id"],
                node["node_id"],
                f"p1:file:{case_id}:{relative_path}",
                ProvenanceLevel.DIRECT_JOIN,
            )
        )

    capability_findings: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for finding in data.findings:
        finding_id = str(finding["finding_id"])
        case_id = str(finding["case_id"])
        relative_path = str(finding["relative_path"])
        column_available = finding.get("column_start") is not None and finding.get("column_end") is not None
        metric_available = finding.get("metric_value") is not None
        node = _node(
            NodeType.STATIC_FINDING,
            case_id,
            {"finding_id": finding_id},
            attributes(
                finding_id=finding_id,
                line_start=finding["line_start"],
                line_end=finding["line_end"],
                column_start=finding.get("column_start"),
                column_end=finding.get("column_end"),
                column_span_status="available" if column_available else "not_available",
                rule_id=finding["rule_id"],
                category=finding["category"],
                matcher=finding["matcher"],
                symbol=finding["symbol"],
                metric_value=finding.get("metric_value"),
                metric_value_status="available" if metric_available else "not_available",
                ruleset_version=finding["ruleset_version"],
                evidence_level=ProvenanceLevel.STATIC_INDICATOR.value,
            ),
            relative_path,
            f"p1:finding:{finding_id}",
        )
        finding_nodes[finding_id] = node
        nodes.append(node)
        edges.append(
            _edge(
                EdgeType.FILE_HAS_FINDING,
                case_id,
                file_nodes[(case_id, relative_path)]["node_id"],
                node["node_id"],
                f"p1:finding:{finding_id}",
                ProvenanceLevel.DIRECT_JOIN,
            )
        )
        if finding["category"] in CAPABILITY_CATEGORIES:
            capability_findings[(case_id, str(finding["category"]), str(finding["symbol"]))].append(finding)

    capability_nodes: dict[tuple[str, str, str], dict[str, Any]] = {}
    for (case_id, category, symbol), findings in sorted(capability_findings.items()):
        node = _node(
            NodeType.API_CAPABILITY,
            case_id,
            {"category": category, "symbol": symbol},
            attributes(
                category=category,
                symbol=symbol,
                matched_rule_ids=sorted({str(row["rule_id"]) for row in findings}),
                capability_status="matched_candidate",
                evidence_level=ProvenanceLevel.STATIC_INDICATOR.value,
            ),
            None,
            None,
        )
        capability_nodes[(case_id, category, symbol)] = node
        nodes.append(node)
        for finding in sorted(findings, key=lambda row: str(row["finding_id"])):
            finding_id = str(finding["finding_id"])
            edges.append(
                _edge(
                    EdgeType.FINDING_MATCHES_CAPABILITY,
                    case_id,
                    finding_nodes[finding_id]["node_id"],
                    node["node_id"],
                    f"p1:finding:{finding_id}",
                    ProvenanceLevel.STATIC_INDICATOR,
                )
            )

    node_rank = {item.value: index for index, item in enumerate(NodeType)}
    edge_rank = {item.value: index for index, item in enumerate(EdgeType)}
    nodes.sort(key=lambda row: (row["case_id"], node_rank[row["node_type"]], row["node_id"]))
    edges.sort(
        key=lambda row: (
            row["case_id"],
            edge_rank[row["edge_type"]],
            row["source_node_id"],
            row["target_node_id"],
        )
    )

    nodes_by_case = Counter(row["case_id"] for row in nodes)
    edges_by_case = Counter(row["case_id"] for row in edges)
    files_by_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in data.files:
        files_by_case[str(row["case_id"])].append(row)
    node_type_by_case = Counter((row["case_id"], row["node_type"]) for row in nodes)
    edge_type_by_case = Counter((row["case_id"], row["edge_type"]) for row in edges)
    coverage: list[dict[str, Any]] = []
    for case_id in data.selected_case_ids:
        case_files = files_by_case[case_id]
        statuses = Counter(str(row.get("static_analysis_status") or "not_available") for row in case_files)
        decode = Counter(str(row.get("decode_status") or "not_available") for row in case_files)
        coverage.append(
            {
                "case_id": case_id,
                "node_count": nodes_by_case[case_id],
                "edge_count": edges_by_case[case_id],
                "file_node_count": node_type_by_case[(case_id, NodeType.FILE.value)],
                "static_finding_node_count": node_type_by_case[(case_id, NodeType.STATIC_FINDING.value)],
                "api_capability_node_count": node_type_by_case[(case_id, NodeType.API_CAPABILITY.value)],
                "skill_contains_file_edge_count": edge_type_by_case[(case_id, EdgeType.SKILL_CONTAINS_FILE.value)],
                "file_has_finding_edge_count": edge_type_by_case[(case_id, EdgeType.FILE_HAS_FINDING.value)],
                "finding_matches_capability_edge_count": edge_type_by_case[(case_id, EdgeType.FINDING_MATCHES_CAPABILITY.value)],
                "decoded_file_count": decode["decoded"],
                "not_decoded_file_count": len(case_files) - decode["decoded"],
                "ast_parse_error_file_count": statuses["python_ast_parse_error"],
                "api_analysis_not_applicable_file_count": statuses["encoding_scan_only"],
                "api_analysis_not_available_file_count": statuses["not_decoded"] + statuses["not_available"],
                "unknown_status_file_count": sum(count for status, count in statuses.items() if status not in KNOWN_STATIC_STATUSES),
            }
        )

    expected = {
        "Skill": len(data.cases),
        "File": len(data.files),
        "StaticFinding": len(data.findings),
        "APICapability": len(capability_nodes),
        "SKILL_CONTAINS_FILE": len(data.files),
        "FILE_HAS_FINDING": len(data.findings),
        "FINDING_MATCHES_CAPABILITY": sum(
            1 for row in data.findings if row["category"] in CAPABILITY_CATEGORIES
        ),
    }
    return nodes, edges, coverage, expected


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def build_graph(
    p1_dir: Path,
    output_dir: Path,
    limit_cases: int | None = None,
    protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    p1_dir = p1_dir.expanduser().resolve()
    protected = (
        protected_dataset_root.expanduser().resolve()
        if protected_dataset_root is not None
        else (Path.cwd() / "Project" / "Dataset").resolve()
    )
    output_dir = _check_output_path(output_dir, protected, p1_dir)
    data = load_p1_graph_input(p1_dir, limit_cases=limit_cases)
    nodes, edges, coverage, expected = construct_graph(data)
    validation = validate_graph_rows(nodes, edges, expected_counts=expected)
    if validation["status"] != "valid":
        raise ValueError("MG0 graph construction failed validation: " + "; ".join(validation["errors"]))

    output_dir.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(nodes, schema=NODE_SCHEMA), output_dir / "graph_nodes.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(edges, schema=EDGE_SCHEMA), output_dir / "graph_edges.parquet", compression="zstd")
    with (output_dir / "graph_coverage.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(COVERAGE_COLUMNS))
        writer.writeheader()
        writer.writerows(coverage)

    manifest = {
        "schema_version": GRAPH_SCHEMA_VERSION,
        "tool": {"name": "kltn-auditor-mg0", "version": TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_artifacts": {
            name: {"sha256": digest, "row_count": data.source_row_counts[name]}
            for name, digest in sorted(data.source_hashes.items())
        },
        "input_directory": str(p1_dir),
        "run_options": {
            "case_selection": "sorted_case_id_prefix",
            "limit_cases": limit_cases,
            "selected_case_count": len(data.selected_case_ids),
            "capability_identity": "case_id+category+symbol",
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "pyarrow": pa.__version__,
        },
        "expected_graph_counts": expected,
        "validation_status": validation["status"],
        "errors": [],
        "contains_predicted_risk_edges": False,
    }
    _write_json(output_dir / "graph_manifest.json", manifest)
    _write_json(output_dir / "graph_validation.json", validation)
    return {
        "output_dir": str(output_dir),
        "node_counts_by_type": validation["node_counts_by_type"],
        "edge_counts_by_type": validation["edge_counts_by_type"],
        "validation_status": validation["status"],
        "selected_case_count": len(data.selected_case_ids),
    }
