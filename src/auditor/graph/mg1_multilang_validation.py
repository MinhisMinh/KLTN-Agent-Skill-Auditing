"""Independent validation for MG1 multilingual structural graph v2."""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from .contracts import EDGE_SCHEMA, FORBIDDEN_FIELDS, NODE_SCHEMA, EdgeType, NodeType
from .mg1_multilang_contracts import (
    CALLSITE_SCHEMA,
    CASE_COVERAGE_COLUMNS,
    FILE_COVERAGE_SCHEMA,
    LANGUAGE_COVERAGE_COLUMNS,
    MG1_MULTILANG_AST_SCHEMA_VERSION,
    MG1_MULTILANG_AST_SCHEMA_VERSION_V2,
    MG1_MULTILANG_CALLSITE_SCHEMA_VERSION,
    MG1_MULTILANG_GRAPH_SCHEMA_VERSION_V2,
    SUPPORTED_MG1_MULTILANG_GRAPH_SCHEMAS,
    PARSE_STATUSES,
    REQUIRED_AST_ATTRIBUTES,
)
from .p1_adapter import sha256_file
from .validation import validate_graph_rows


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return value


def _forbidden_count(value: Any) -> int:
    if isinstance(value, dict):
        return sum(
            int(str(key).casefold() in FORBIDDEN_FIELDS) + _forbidden_count(item)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return sum(_forbidden_count(item) for item in value)
    return 0


def _read_csv(path: Path, columns: tuple[str, ...]) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != list(columns):
            raise ValueError(f"{path.name} does not match its schema")
        return list(reader)


def validate_mg1_multilang_directory(graph_dir: Path) -> dict[str, Any]:
    graph_dir = graph_dir.expanduser().resolve()
    required = {
        name: graph_dir / name
        for name in (
            "graph_nodes.parquet",
            "graph_edges.parquet",
            "file_coverage.parquet",
            "callsites.parquet",
            "case_coverage.csv",
            "language_coverage.csv",
            "parser_registry.json",
            "python_v1_comparison.json",
            "mg2a_callsite_contract.json",
            "graph_manifest.json",
            "mg1_multilang_validation.json",
        )
    }
    missing = [str(path) for path in required.values() if not path.is_file()]
    if missing:
        raise FileNotFoundError("missing MG1 multilingual artifacts: " + ", ".join(missing))
    if pq.ParquetFile(required["graph_nodes.parquet"]).schema_arrow != NODE_SCHEMA:
        raise ValueError("graph_nodes.parquet does not match NODE_SCHEMA")
    if pq.ParquetFile(required["graph_edges.parquet"]).schema_arrow != EDGE_SCHEMA:
        raise ValueError("graph_edges.parquet does not match EDGE_SCHEMA")
    if pq.ParquetFile(required["file_coverage.parquet"]).schema_arrow != FILE_COVERAGE_SCHEMA:
        raise ValueError("file_coverage.parquet does not match FILE_COVERAGE_SCHEMA")
    if pq.ParquetFile(required["callsites.parquet"]).schema_arrow != CALLSITE_SCHEMA:
        raise ValueError("callsites.parquet does not match CALLSITE_SCHEMA")

    manifest = _load_json(required["graph_manifest.json"])
    stored_validation = _load_json(required["mg1_multilang_validation.json"])
    if manifest.get("schema_version") not in SUPPORTED_MG1_MULTILANG_GRAPH_SCHEMAS:
        raise ValueError("unsupported MG1 multilingual schema version")
    expected_ast_schema = (
        MG1_MULTILANG_AST_SCHEMA_VERSION_V2
        if manifest.get("schema_version") == MG1_MULTILANG_GRAPH_SCHEMA_VERSION_V2
        else MG1_MULTILANG_AST_SCHEMA_VERSION
    )
    if manifest.get("ast_schema_version") != expected_ast_schema:
        raise ValueError("unexpected AST schema version")
    if manifest.get("callsite_schema_version") != MG1_MULTILANG_CALLSITE_SCHEMA_VERSION:
        raise ValueError("unexpected callsite schema version")
    errors: list[str] = []
    for field in (
        "contains_predicted_risk_edges",
        "contains_behavioral_edges",
        "contains_benchmark_labels",
        "mg2b_v1_modified",
        "mg3_regenerated",
    ):
        if manifest.get(field) is not False:
            errors.append(f"manifest must declare {field}=false")
    if _forbidden_count(manifest):
        errors.append("manifest contains prohibited benchmark/review/split metadata fields")

    for name, metadata in manifest.get("output_artifacts", {}).items():
        path = graph_dir / name
        if not path.is_file() or sha256_file(path) != metadata.get("sha256"):
            errors.append(f"output artifact hash mismatch: {name}")
    for name, metadata in manifest.get("source_artifacts", {}).items():
        source_path = metadata.get("path")
        if source_path and Path(str(source_path)).is_file():
            if sha256_file(Path(str(source_path))) != metadata.get("sha256"):
                errors.append(f"source artifact hash mismatch: {name}")

    nodes = pq.read_table(required["graph_nodes.parquet"]).to_pylist()
    edges = pq.read_table(required["graph_edges.parquet"]).to_pylist()
    graph_report = validate_graph_rows(
        nodes,
        edges,
        expected_counts=manifest.get("expected_graph_counts"),
        schema_version=str(manifest["schema_version"]),
    )
    errors.extend(graph_report["errors"])
    node_by_id = {str(row["node_id"]): row for row in nodes}
    ast_ids: set[str] = set()
    missing_attribute_count = 0
    invalid_attribute_count = 0
    language_counts: Counter[str] = Counter()
    parsed_attributes: dict[str, dict[str, Any]] = {}
    for row in nodes:
        if row["node_type"] != NodeType.AST_ENTITY.value:
            continue
        node_id = str(row["node_id"])
        ast_ids.add(node_id)
        attributes = json.loads(str(row["attributes_json"]))
        parsed_attributes[node_id] = attributes
        missing_attribute_count += int(not REQUIRED_AST_ATTRIBUTES.issubset(attributes))
        if (
            attributes.get("attribute_schema_version") != expected_ast_schema
            or attributes.get("normalized_kind") not in {
                "MODULE", "FUNCTION", "CLASS", "IMPORT", "CALL", "COMMAND",
                "ASSIGNMENT", "CONDITIONAL", "LOOP", "TRY", "DATA_LITERAL",
                "CONFIG_ENTRY", "OTHER",
            }
            or attributes.get("static_analysis_status") not in PARSE_STATUSES
            or int(attributes.get("line_start", 0)) < 1
            or int(attributes.get("line_end", 0)) < int(attributes.get("line_start", 0))
        ):
            invalid_attribute_count += 1
        language_counts[str(attributes.get("language_id"))] += 1
    if missing_attribute_count:
        errors.append(f"AST entities missing required attributes: {missing_attribute_count}")
    if invalid_attribute_count:
        errors.append(f"AST entities with invalid attributes: {invalid_attribute_count}")

    file_coverage = pq.read_table(required["file_coverage.parquet"]).to_pylist()
    file_keys = [(str(row["case_id"]), str(row["relative_path"])) for row in file_coverage]
    if len(file_keys) != len(set(file_keys)):
        errors.append("duplicate file coverage keys")
    invalid_status_count = sum(str(row["parse_status"]) not in PARSE_STATUSES for row in file_coverage)
    if invalid_status_count:
        errors.append(f"invalid file parse statuses: {invalid_status_count}")
    parsed_statuses = {"parsed", "parsed_entity_limit_exceeded", "parsed_depth_limit_exceeded"}
    roots_by_file: Counter[tuple[str, str]] = Counter()
    for edge in edges:
        if edge["edge_type"] == EdgeType.FILE_HAS_AST_ROOT.value:
            target = node_by_id[str(edge["target_node_id"])]
            roots_by_file[(str(target["case_id"]), str(target["relative_path"]))] += 1
    coverage_mismatch_count = 0
    for row in file_coverage:
        key = (str(row["case_id"]), str(row["relative_path"]))
        expected_root_count = 1 if row["parse_status"] in parsed_statuses else 0
        if roots_by_file[key] != expected_root_count or int(row["entity_count"]) < expected_root_count:
            coverage_mismatch_count += 1
    if coverage_mismatch_count:
        errors.append(f"file/root coverage mismatches: {coverage_mismatch_count}")

    callsites = pq.read_table(required["callsites.parquet"]).to_pylist()
    callsite_ids = [str(row["callsite_id"]) for row in callsites]
    if len(callsite_ids) != len(set(callsite_ids)):
        errors.append("duplicate callsite IDs")
    orphan_callsites = 0
    invalid_callsites = 0
    for row in callsites:
        entity_id = str(row["ast_entity_id"])
        node = node_by_id.get(entity_id)
        if node is None or entity_id not in ast_ids:
            orphan_callsites += 1
            continue
        attributes = parsed_attributes[entity_id]
        if not (
            node["case_id"] == row["case_id"]
            and node["relative_path"] == row["relative_path"]
            and attributes.get("language_id") == row["language_id"]
            and row["flow_analysis_status"] in {"EXTERNAL_PYTHON_MG2B_V1", "NOT_SUPPORTED"}
        ):
            invalid_callsites += 1
    if orphan_callsites:
        errors.append(f"orphan callsites: {orphan_callsites}")
    if invalid_callsites:
        errors.append(f"invalid callsite joins/statuses: {invalid_callsites}")

    case_coverage = _read_csv(required["case_coverage.csv"], CASE_COVERAGE_COLUMNS)
    language_coverage = _read_csv(required["language_coverage.csv"], LANGUAGE_COVERAGE_COLUMNS)
    skill_count = graph_report["node_counts_by_type"].get(NodeType.SKILL.value, 0)
    if len(case_coverage) != skill_count:
        errors.append(f"case coverage row mismatch: {len(case_coverage)} vs {skill_count}")
    if sum(int(row["total_file_count"]) for row in language_coverage) != len(file_coverage):
        errors.append("language coverage total does not match file coverage")
    summary = manifest.get("coverage_summary", {})
    if summary.get("total_file_count") != len(file_coverage):
        errors.append("manifest total_file_count does not match file coverage")
    if summary.get("callsite_count") != len(callsites):
        errors.append("manifest callsite_count does not match callsites")
    comparison = _load_json(required["python_v1_comparison.json"])
    if comparison.get("status") == "regression_detected":
        errors.append("Python v1/v2 comparison reports a regression")
    contract = _load_json(required["mg2a_callsite_contract.json"])
    if contract.get("schema_version") != MG1_MULTILANG_CALLSITE_SCHEMA_VERSION:
        errors.append("MG2A callsite contract schema mismatch")
    if contract.get("label_fields_included") is not False:
        errors.append("MG2A callsite contract must exclude labels")
    if stored_validation.get("status") != "valid":
        errors.append("stored MG1 multilingual validation is not valid")

    prohibited_edges = {
        str(row["edge_type"])
        for row in edges
        if str(row["edge_type"]) in {"CALLS", "DATA_FLOWS_TO", "REACHES", "CONFLICTS_WITH", "RISK_EDGE"}
    }
    if prohibited_edges:
        errors.append("prohibited behavioral/risk edges: " + ", ".join(sorted(prohibited_edges)))
    report = {
        **graph_report,
        "status": "valid" if not errors else "invalid",
        "errors": errors,
        "file_coverage_row_count": len(file_coverage),
        "callsite_count": len(callsites),
        "ast_entity_counts_by_language": dict(sorted(language_counts.items())),
        "missing_required_ast_attribute_count": missing_attribute_count,
        "invalid_ast_attribute_count": invalid_attribute_count,
        "invalid_file_parse_status_count": invalid_status_count,
        "file_root_coverage_mismatch_count": coverage_mismatch_count,
        "orphan_callsite_count": orphan_callsites,
        "invalid_callsite_count": invalid_callsites,
        "prohibited_behavioral_edge_count": len(prohibited_edges),
        "python_v1_comparison_status": comparison.get("status"),
    }
    if errors:
        raise ValueError("MG1 multilingual validation failed: " + "; ".join(errors))
    return report
