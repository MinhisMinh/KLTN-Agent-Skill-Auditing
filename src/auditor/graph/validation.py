"""Referential-integrity, provenance, and leakage validation for evidence graphs."""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from .contracts import (
    COVERAGE_COLUMNS,
    MG1_COVERAGE_COLUMNS,
    EDGE_SCHEMA,
    CAPABILITY_CATEGORIES,
    FORBIDDEN_FIELDS,
    GRAPH_SCHEMA_VERSION,
    MG1_GRAPH_SCHEMA_VERSION,
    KNOWN_STATIC_STATUSES,
    NODE_SCHEMA,
    EdgeType,
    NodeType,
    ProvenanceLevel,
)


def _recursive_forbidden_count(value: Any) -> int:
    if isinstance(value, dict):
        return sum(
            int(str(key).casefold() in FORBIDDEN_FIELDS)
            + _recursive_forbidden_count(item)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return sum(_recursive_forbidden_count(item) for item in value)
    return 0


def validate_graph_rows(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    expected_counts: dict[str, int] | None = None,
    schema_version: str = GRAPH_SCHEMA_VERSION,
) -> dict[str, Any]:
    errors: list[str] = []
    node_ids = [str(row["node_id"]) for row in nodes]
    edge_ids = [str(row["edge_id"]) for row in edges]
    duplicate_nodes = len(node_ids) - len(set(node_ids))
    duplicate_edges = len(edge_ids) - len(set(edge_ids))
    if duplicate_nodes:
        errors.append(f"duplicate node IDs: {duplicate_nodes}")
    if duplicate_edges:
        errors.append(f"duplicate edge IDs: {duplicate_edges}")

    node_by_id = {str(row["node_id"]): row for row in nodes}
    orphan_count = 0
    cross_case_count = 0
    unknown_edge_types: set[str] = set()
    unknown_provenance: set[str] = set()
    allowed_edges = {item.value for item in EdgeType}
    allowed_provenance = {item.value for item in ProvenanceLevel}
    for edge in edges:
        source = node_by_id.get(str(edge["source_node_id"]))
        target = node_by_id.get(str(edge["target_node_id"]))
        if source is None or target is None:
            orphan_count += 1
            continue
        if not (
            source["case_id"] == target["case_id"] == edge["case_id"]
        ):
            cross_case_count += 1
        if edge["edge_type"] not in allowed_edges:
            unknown_edge_types.add(str(edge["edge_type"]))
        if edge["provenance_level"] not in allowed_provenance:
            unknown_provenance.add(str(edge["provenance_level"]))
    if orphan_count:
        errors.append(f"orphan edge endpoints: {orphan_count}")
    if cross_case_count:
        errors.append(f"cross-case edges: {cross_case_count}")

    forbidden_count = 0
    malformed_attribute_count = 0
    parsed_node_attributes: dict[str, dict[str, Any]] = {}
    for row in nodes:
        try:
            value = json.loads(str(row["attributes_json"]))
        except (TypeError, ValueError, json.JSONDecodeError):
            malformed_attribute_count += 1
            continue
        forbidden_count += _recursive_forbidden_count(value)
        if isinstance(value, dict):
            parsed_node_attributes[str(row["node_id"])] = value
    for row in edges:
        try:
            value = json.loads(str(row["attributes_json"]))
        except (TypeError, ValueError, json.JSONDecodeError):
            malformed_attribute_count += 1
            continue
        forbidden_count += _recursive_forbidden_count(value)
    if forbidden_count:
        errors.append(f"prohibited metadata fields in attributes: {forbidden_count}")
    if malformed_attribute_count:
        errors.append(f"malformed attributes_json rows: {malformed_attribute_count}")

    node_type_counts = Counter(str(row["node_type"]) for row in nodes)
    edge_type_counts = Counter(str(row["edge_type"]) for row in edges)
    allowed_nodes = {item.value for item in NodeType}
    unknown_node_types = sorted(set(node_type_counts) - allowed_nodes)
    if unknown_node_types:
        errors.append("unexpected node types: " + ", ".join(unknown_node_types))
    if unknown_edge_types:
        errors.append("unexpected edge types: " + ", ".join(sorted(unknown_edge_types)))
    if unknown_provenance:
        errors.append(
            "unexpected provenance levels: " + ", ".join(sorted(unknown_provenance))
        )

    expected_topology = {
        EdgeType.SKILL_CONTAINS_FILE.value: (
            NodeType.SKILL.value,
            NodeType.FILE.value,
            ProvenanceLevel.DIRECT_JOIN.value,
        ),
        EdgeType.FILE_HAS_FINDING.value: (
            NodeType.FILE.value,
            NodeType.STATIC_FINDING.value,
            ProvenanceLevel.DIRECT_JOIN.value,
        ),
        EdgeType.FINDING_MATCHES_CAPABILITY.value: (
            NodeType.STATIC_FINDING.value,
            NodeType.API_CAPABILITY.value,
            ProvenanceLevel.STATIC_INDICATOR.value,
        ),
        EdgeType.FILE_HAS_AST_ROOT.value: (
            NodeType.FILE.value,
            NodeType.AST_ENTITY.value,
            ProvenanceLevel.STATIC_STRUCTURE.value,
        ),
        EdgeType.AST_CONTAINS_ENTITY.value: (
            NodeType.AST_ENTITY.value,
            NodeType.AST_ENTITY.value,
            ProvenanceLevel.STATIC_STRUCTURE.value,
        ),
        EdgeType.AST_REPRESENTS_OPERATION.value: (
            NodeType.AST_ENTITY.value,
            NodeType.OPERATION.value,
            ProvenanceLevel.STATIC_OPERATION.value,
        ),
        EdgeType.STATIC_DATA_DEPENDENCY.value: (
            NodeType.OPERATION.value,
            NodeType.OPERATION.value,
            ProvenanceLevel.STATIC_DATAFLOW.value,
        ),
        EdgeType.POLICY_ASSESSES_OPERATION.value: (
            NodeType.POLICY_ASSESSMENT.value,
            NodeType.OPERATION.value,
            ProvenanceLevel.POLICY_ASSESSMENT.value,
        ),
    }
    containment_by_target: Counter[str] = Counter()
    finding_owner_by_target: Counter[str] = Counter()
    capability_match_by_target: Counter[str] = Counter()
    ast_root_by_target: Counter[str] = Counter()
    ast_parent_by_target: Counter[str] = Counter()
    operation_owner_by_target: Counter[str] = Counter()
    topology_error_count = 0
    for edge in edges:
        source = node_by_id.get(str(edge["source_node_id"]))
        target = node_by_id.get(str(edge["target_node_id"]))
        specification = expected_topology.get(str(edge["edge_type"]))
        if source is None or target is None or specification is None:
            continue
        source_type, target_type, provenance = specification
        if (
            source["node_type"] != source_type
            or target["node_type"] != target_type
            or edge["provenance_level"] != provenance
        ):
            topology_error_count += 1
        if edge["edge_type"] == EdgeType.SKILL_CONTAINS_FILE.value:
            containment_by_target[str(target["node_id"])] += 1
        elif edge["edge_type"] == EdgeType.FILE_HAS_FINDING.value:
            finding_owner_by_target[str(target["node_id"])] += 1
        elif edge["edge_type"] == EdgeType.FINDING_MATCHES_CAPABILITY.value:
            capability_match_by_target[str(target["node_id"])] += 1
            finding_attributes = parsed_node_attributes.get(str(source["node_id"]), {})
            capability_attributes = parsed_node_attributes.get(str(target["node_id"]), {})
            if (
                finding_attributes.get("category") not in CAPABILITY_CATEGORIES
                or finding_attributes.get("category") != capability_attributes.get("category")
                or finding_attributes.get("symbol") != capability_attributes.get("symbol")
            ):
                topology_error_count += 1
        elif edge["edge_type"] == EdgeType.FILE_HAS_AST_ROOT.value:
            ast_root_by_target[str(target["node_id"])] += 1
            target_attributes = parsed_node_attributes.get(str(target["node_id"]), {})
            if (
                not (
                    target_attributes.get("ast_kind") == "Module"
                    or target_attributes.get("normalized_kind") == "MODULE"
                )
                or source.get("relative_path") != target.get("relative_path")
            ):
                topology_error_count += 1
        elif edge["edge_type"] == EdgeType.AST_CONTAINS_ENTITY.value:
            ast_parent_by_target[str(target["node_id"])] += 1
            if source.get("relative_path") != target.get("relative_path"):
                topology_error_count += 1
        elif edge["edge_type"] == EdgeType.AST_REPRESENTS_OPERATION.value:
            operation_owner_by_target[str(target["node_id"])] += 1
            if source.get("relative_path") != target.get("relative_path"):
                topology_error_count += 1
        elif edge["edge_type"] == EdgeType.STATIC_DATA_DEPENDENCY.value:
            if source.get("relative_path") != target.get("relative_path"):
                topology_error_count += 1
    file_ids = {
        str(row["node_id"]) for row in nodes if row["node_type"] == NodeType.FILE.value
    }
    finding_ids = {
        str(row["node_id"])
        for row in nodes
        if row["node_type"] == NodeType.STATIC_FINDING.value
    }
    capability_ids = {
        str(row["node_id"])
        for row in nodes
        if row["node_type"] == NodeType.API_CAPABILITY.value
    }
    ast_ids = {
        str(row["node_id"])
        for row in nodes
        if row["node_type"] == NodeType.AST_ENTITY.value
    }
    operation_ids = {
        str(row["node_id"])
        for row in nodes
        if row["node_type"] == NodeType.OPERATION.value
    }
    topology_error_count += sum(containment_by_target[node_id] != 1 for node_id in file_ids)
    topology_error_count += sum(finding_owner_by_target[node_id] != 1 for node_id in finding_ids)
    topology_error_count += sum(capability_match_by_target[node_id] < 1 for node_id in capability_ids)
    for node_id in ast_ids:
        node_attributes = parsed_node_attributes.get(node_id, {})
        is_root = (
            node_attributes.get("ast_kind") == "Module"
            or node_attributes.get("normalized_kind") == "MODULE"
        )
        if is_root:
            topology_error_count += ast_root_by_target[node_id] != 1
            topology_error_count += ast_parent_by_target[node_id] != 0
        else:
            topology_error_count += ast_root_by_target[node_id] != 0
            topology_error_count += ast_parent_by_target[node_id] != 1
    topology_error_count += sum(operation_owner_by_target[node_id] != 1 for node_id in operation_ids)
    if topology_error_count:
        errors.append(f"edge topology/provenance errors: {topology_error_count}")

    finding_count = node_type_counts[NodeType.STATIC_FINDING.value]
    finding_join_edges = edge_type_counts[EdgeType.FILE_HAS_FINDING.value]
    finding_join_covered = (
        finding_count == finding_join_edges
        and all(finding_owner_by_target[node_id] == 1 for node_id in finding_ids)
    )
    if not finding_join_covered:
        errors.append(
            f"finding/file join coverage mismatch: {finding_join_edges} edges for {finding_count} findings"
        )

    if expected_counts:
        actual = {
            "Skill": node_type_counts[NodeType.SKILL.value],
            "File": node_type_counts[NodeType.FILE.value],
            "StaticFinding": finding_count,
            "APICapability": node_type_counts[NodeType.API_CAPABILITY.value],
            "SKILL_CONTAINS_FILE": edge_type_counts[EdgeType.SKILL_CONTAINS_FILE.value],
            "FILE_HAS_FINDING": finding_join_edges,
            "FINDING_MATCHES_CAPABILITY": edge_type_counts[
                EdgeType.FINDING_MATCHES_CAPABILITY.value
            ],
            "ASTEntity": node_type_counts[NodeType.AST_ENTITY.value],
            "FILE_HAS_AST_ROOT": edge_type_counts[EdgeType.FILE_HAS_AST_ROOT.value],
            "AST_CONTAINS_ENTITY": edge_type_counts[
                EdgeType.AST_CONTAINS_ENTITY.value
            ],
            "Operation": node_type_counts[NodeType.OPERATION.value],
            "AST_REPRESENTS_OPERATION": edge_type_counts[
                EdgeType.AST_REPRESENTS_OPERATION.value
            ],
            "STATIC_DATA_DEPENDENCY": edge_type_counts[
                EdgeType.STATIC_DATA_DEPENDENCY.value
            ],
            "PolicyAssessment": node_type_counts[NodeType.POLICY_ASSESSMENT.value],
            "POLICY_ASSESSES_OPERATION": edge_type_counts[
                EdgeType.POLICY_ASSESSES_OPERATION.value
            ],
        }
        for key, expected in expected_counts.items():
            if actual.get(key) != expected:
                errors.append(f"count mismatch for {key}: expected {expected}, observed {actual.get(key)}")

    unexpected_file_statuses: set[str] = set()
    for row in nodes:
        if row["node_type"] != NodeType.FILE.value:
            continue
        status = str(
            parsed_node_attributes.get(str(row["node_id"]), {}).get(
                "static_analysis_status"
            )
        )
        if status not in KNOWN_STATIC_STATUSES | {"not_available"}:
            unexpected_file_statuses.add(status)
    if unexpected_file_statuses:
        errors.append(
            "unexpected file analysis statuses: "
            + ", ".join(sorted(unexpected_file_statuses))
        )
    unexpected_values = sorted(
        set(unknown_node_types)
        | unknown_edge_types
        | unknown_provenance
        | unexpected_file_statuses
    )
    return {
        "schema_version": schema_version,
        "status": "valid" if not errors else "invalid",
        "node_count": len(nodes),
        "edge_count": len(edges),
        "node_counts_by_type": dict(sorted(node_type_counts.items())),
        "edge_counts_by_type": dict(sorted(edge_type_counts.items())),
        "orphan_endpoint_count": orphan_count,
        "duplicate_node_id_count": duplicate_nodes,
        "duplicate_edge_id_count": duplicate_edges,
        "cross_case_edge_count": cross_case_count,
        "forbidden_field_occurrence_count": forbidden_count,
        "malformed_attributes_count": malformed_attribute_count,
        "topology_error_count": topology_error_count,
        "findings_join_coverage": {
            "finding_node_count": finding_count,
            "file_has_finding_edge_count": finding_join_edges,
            "fully_covered": finding_join_covered,
        },
        "ast_structure_coverage": {
            "ast_entity_node_count": len(ast_ids),
            "module_root_count": sum(
                (
                    parsed_node_attributes.get(node_id, {}).get("ast_kind") == "Module"
                    or parsed_node_attributes.get(node_id, {}).get("normalized_kind") == "MODULE"
                )
                for node_id in ast_ids
            ),
            "file_root_edge_count": edge_type_counts[EdgeType.FILE_HAS_AST_ROOT.value],
            "containment_edge_count": edge_type_counts[
                EdgeType.AST_CONTAINS_ENTITY.value
            ],
        },
        "unexpected_status": {
            "count": len(unexpected_values),
            "values": unexpected_values,
        },
        "errors": errors,
    }


def _schema_names(path: Path) -> list[str]:
    return pq.ParquetFile(path).schema_arrow.names


def validate_graph_directory(graph_dir: Path) -> dict[str, Any]:
    graph_dir = graph_dir.expanduser().resolve()
    required = {
        "nodes": graph_dir / "graph_nodes.parquet",
        "edges": graph_dir / "graph_edges.parquet",
        "manifest": graph_dir / "graph_manifest.json",
        "validation": graph_dir / "graph_validation.json",
        "coverage": graph_dir / "graph_coverage.csv",
    }
    missing = [str(path) for path in required.values() if not path.is_file()]
    if missing:
        raise FileNotFoundError("Missing graph artifacts: " + ", ".join(missing))
    if _schema_names(required["nodes"]) != NODE_SCHEMA.names:
        raise ValueError("graph_nodes.parquet does not match the graph node schema")
    if _schema_names(required["edges"]) != EDGE_SCHEMA.names:
        raise ValueError("graph_edges.parquet does not match the graph edge schema")

    nodes = pq.read_table(required["nodes"]).to_pylist()
    edges = pq.read_table(required["edges"]).to_pylist()
    manifest = json.loads(required["manifest"].read_text(encoding="utf-8"))
    stored_validation = json.loads(required["validation"].read_text(encoding="utf-8"))
    expected = manifest.get("expected_graph_counts")
    schema_version = manifest.get("schema_version")
    if schema_version not in {GRAPH_SCHEMA_VERSION, MG1_GRAPH_SCHEMA_VERSION}:
        raise ValueError(f"Unsupported graph schema_version: {schema_version}")
    report = validate_graph_rows(
        nodes,
        edges,
        expected_counts=expected,
        schema_version=schema_version,
    )
    with required["coverage"].open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        expected_coverage_columns = (
            MG1_COVERAGE_COLUMNS
            if schema_version == MG1_GRAPH_SCHEMA_VERSION
            else COVERAGE_COLUMNS
        )
        if reader.fieldnames != list(expected_coverage_columns):
            report["errors"].append("graph_coverage.csv does not match the graph coverage schema")
        coverage_rows = list(reader)
    skill_count = report["node_counts_by_type"].get(NodeType.SKILL.value, 0)
    if len(coverage_rows) != skill_count:
        report["errors"].append(
            f"coverage row mismatch: expected {skill_count}, observed {len(coverage_rows)}"
        )
    if manifest.get("contains_predicted_risk_edges") is not False:
        report["errors"].append("manifest must declare contains_predicted_risk_edges=false")
    if (
        schema_version == MG1_GRAPH_SCHEMA_VERSION
        and manifest.get("contains_behavioral_edges") is not False
    ):
        report["errors"].append("MG1 manifest must declare contains_behavioral_edges=false")
    manifest_forbidden = _recursive_forbidden_count(manifest)
    if manifest_forbidden:
        report["forbidden_field_occurrence_count"] += manifest_forbidden
        report["errors"].append(
            f"prohibited metadata fields in manifest: {manifest_forbidden}"
        )
    if stored_validation.get("status") != "valid":
        report["errors"].append("stored graph_validation.json is not valid")
    if schema_version == MG1_GRAPH_SCHEMA_VERSION:
        report["ast_coverage"] = stored_validation.get("ast_coverage", {})
    report["status"] = "valid" if not report["errors"] else "invalid"
    if report["errors"]:
        raise ValueError("Graph validation failed: " + "; ".join(report["errors"]))
    return report
