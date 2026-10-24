"""Independent validation for MG2B multilingual conservative dataflow v2."""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from .contracts import EDGE_SCHEMA, FORBIDDEN_FIELDS, EdgeType, ProvenanceLevel, versioned_stable_id
from .mg1_multilang_contracts import MG1_MULTILANG_GRAPH_SCHEMA_VERSION
from .mg1_multilang_validation import validate_mg1_multilang_directory
from .mg2_dataflow import SINK_TYPES, SOURCE_TYPES
from .mg2a_multilang_contracts import (
    MG2A_MULTILANG_CATALOG_VERSION,
    MG2A_MULTILANG_SCHEMA_VERSION,
    MULTILANG_OPERATION_SCHEMA,
)
from .mg2a_multilang_validation import validate_mg2a_multilang_directory
from .mg2b_multilang_contracts import (
    DISTRIBUTION_COLUMNS,
    EVIDENCE_SCHEMA,
    FILE_COVERAGE_COLUMNS,
    FLOW_KINDS,
    FLOW_SCHEMA,
    FLOW_STATUSES,
    LANGUAGE_COVERAGE_COLUMNS,
    LIMITATION_COLUMNS,
    MG2B_MULTILANG_RULE_VERSION,
    MG2B_MULTILANG_SCHEMA_VERSION,
    REVIEW_QUEUE_COLUMNS,
)
from .mg2b_validation import validate_mg2b_directory
from .p1_adapter import sha256_file


ARTIFACT_NAMES = (
    "flow_candidates.parquet", "flow_evidence.parquet", "flow_edges.parquet",
    "flow_coverage.csv", "language_flow_coverage.csv",
    "flow_status_distribution.csv", "source_sink_type_distribution.csv",
    "analysis_limitations.csv", "flow_review_queue.csv",
    "mg2b_v1_v2_comparison.json", "scientific_quality_report.md",
)


def _json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} must contain an object")
    return value


def _csv(path: Path, columns: tuple[str, ...]) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != list(columns):
            raise ValueError(f"{path.name} does not match its schema")
        return list(reader)


def _forbidden_count(value: Any) -> int:
    if isinstance(value, dict):
        return sum(int(str(key).casefold() in FORBIDDEN_FIELDS) + _forbidden_count(item) for key, item in value.items())
    if isinstance(value, list):
        return sum(_forbidden_count(item) for item in value)
    return 0


def validate_multilang_flow_rows(
    flows: list[dict[str, Any]], evidence: list[dict[str, Any]],
    edges: list[dict[str, Any]], operations: list[dict[str, Any]],
) -> dict[str, Any]:
    errors: list[str] = []
    operation_by_id = {str(row["operation_id"]): row for row in operations}
    flow_ids = [str(row["flow_id"]) for row in flows]
    evidence_ids = [str(row["evidence_id"]) for row in evidence]
    edge_ids = [str(row["edge_id"]) for row in edges]
    duplicate_flows = len(flow_ids) - len(set(flow_ids))
    duplicate_evidence = len(evidence_ids) - len(set(evidence_ids))
    duplicate_edges = len(edge_ids) - len(set(edge_ids))
    invalid_flows = cross_case = orphan_endpoints = forbidden = 0
    for row in flows:
        source = operation_by_id.get(str(row["source_operation_id"]))
        sink = operation_by_id.get(str(row["sink_operation_id"]))
        if source is None or sink is None:
            orphan_endpoints += 1
            invalid_flows += 1
            continue
        if not (source["case_id"] == sink["case_id"] == row["case_id"]):
            cross_case += 1
        expected_id = versioned_stable_id(
            MG2B_MULTILANG_SCHEMA_VERSION, "flow", case_id=row["case_id"],
            relative_path=row["relative_path"], language_id=row["language_id"],
            source_operation_id=row["source_operation_id"],
            sink_operation_id=row["sink_operation_id"], flow_kind=row["flow_kind"],
        )
        invalid = not (
            row["flow_id"] == expected_id
            and row["schema_version"] == MG2B_MULTILANG_SCHEMA_VERSION
            and row["rule_version"] == MG2B_MULTILANG_RULE_VERSION
            and row["flow_status"] in FLOW_STATUSES
            and row["flow_kind"] in FLOW_KINDS
            and row["language_id"] in {"shell", "javascript", "typescript"}
            and source["relative_path"] == sink["relative_path"] == row["relative_path"]
            and source["language_id"] == sink["language_id"] == row["language_id"]
            and source["operation_type"] == row["source_operation_type"]
            and sink["operation_type"] == row["sink_operation_type"]
            and source["ast_entity_id"] == row["source_ast_entity_id"]
            and sink["ast_entity_id"] == row["sink_ast_entity_id"]
            and source["operation_type"] in SOURCE_TYPES
            and sink["operation_type"] in SINK_TYPES
        )
        parsed: dict[str, Any] = {}
        for field, kind in (("source_span", dict), ("sink_span", dict), ("propagation_steps", list), ("evidence_refs", list), ("limitations", list)):
            try:
                value = json.loads(str(row[field]))
            except (TypeError, ValueError, json.JSONDecodeError):
                invalid = True
                continue
            parsed[field] = value
            if not isinstance(value, kind):
                invalid = True
            forbidden += _forbidden_count(value)
        if source["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" or sink["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED":
            if row["flow_status"] != "POSSIBLE_BUT_UNRESOLVED":
                invalid = True
        if row["flow_status"] == "STATICALLY_SUPPORTED" and any(bool(step.get("uncertain")) for step in parsed.get("propagation_steps", []) if isinstance(step, dict)):
            invalid = True
        steps = parsed.get("propagation_steps", [])
        if (
            not steps
            or steps[0].get("step_kind") != "SOURCE_OPERATION"
            or steps[-1].get("step_kind") != "SINK_OPERATION"
            or any(step.get("source_operation_ids") != [row["source_operation_id"]] for step in steps if isinstance(step, dict))
        ):
            invalid = True
        if invalid:
            invalid_flows += 1
        forbidden += _forbidden_count(row)

    flow_by_id = {str(row["flow_id"]): row for row in flows}
    evidence_per_flow: Counter[str] = Counter()
    invalid_evidence = 0
    for row in evidence:
        flow = flow_by_id.get(str(row["flow_id"]))
        step = None
        if flow is not None:
            steps = json.loads(str(flow["propagation_steps"]))
            index = int(row["step_index"])
            if 0 <= index < len(steps):
                step = steps[index]
        expected_evidence_id = (
            versioned_stable_id(
                MG2B_MULTILANG_SCHEMA_VERSION, "evidence", flow_id=row["flow_id"],
                step_index=row["step_index"], step=step,
            )
            if step is not None else None
        )
        if flow is None or step is None or not (
            row["evidence_id"] == expected_evidence_id
            and row["case_id"] == flow["case_id"]
            and row["relative_path"] == flow["relative_path"]
            and row["language_id"] == flow["language_id"]
            and row["schema_version"] == MG2B_MULTILANG_SCHEMA_VERSION
            and row["step_kind"] == step.get("step_kind")
            and row["symbol"] == step.get("symbol")
            and row["line_start"] == step.get("line_start")
            and row["line_end"] == step.get("line_end")
            and row["column_start"] == step.get("column_start")
            and row["column_end"] == step.get("column_end")
            and row["uncertain"] == bool(step.get("uncertain"))
        ):
            invalid_evidence += 1
        evidence_per_flow[str(row["flow_id"])] += 1
        forbidden += _forbidden_count(row)
    for flow in flows:
        steps = json.loads(str(flow["propagation_steps"]))
        if evidence_per_flow[str(flow["flow_id"])] != len(steps):
            invalid_evidence += 1

    edge_per_flow: Counter[str] = Counter()
    invalid_edges = 0
    for edge in edges:
        try:
            attributes = json.loads(str(edge["attributes_json"]))
        except (TypeError, ValueError, json.JSONDecodeError):
            invalid_edges += 1
            continue
        flow = flow_by_id.get(str(attributes.get("flow_id")))
        expected_edge_id = (
            versioned_stable_id(
                MG2B_MULTILANG_SCHEMA_VERSION, "edge", case_id=flow["case_id"],
                source_node_id=flow["source_operation_id"], target_node_id=flow["sink_operation_id"],
                edge_type=EdgeType.STATIC_DATA_DEPENDENCY.value, flow_id=flow["flow_id"],
            )
            if flow is not None else None
        )
        if flow is None or not (
            edge["edge_id"] == expected_edge_id
            and edge["edge_type"] == EdgeType.STATIC_DATA_DEPENDENCY.value
            and edge["provenance_level"] == ProvenanceLevel.STATIC_DATAFLOW.value
            and edge["case_id"] == flow["case_id"]
            and edge["source_node_id"] == flow["source_operation_id"]
            and edge["target_node_id"] == flow["sink_operation_id"]
            and attributes.get("attribute_schema_version") == MG2B_MULTILANG_SCHEMA_VERSION
        ):
            invalid_edges += 1
        edge_per_flow[str(attributes.get("flow_id"))] += 1
        forbidden += _forbidden_count(attributes)
    invalid_edges += sum(edge_per_flow[flow_id] != 1 for flow_id in flow_by_id)

    for count, label in (
        (duplicate_flows, "duplicate flow IDs"),
        (duplicate_evidence, "duplicate evidence IDs"),
        (duplicate_edges, "duplicate edge IDs"),
        (invalid_flows, "invalid flow rows"),
        (invalid_evidence, "invalid evidence rows"),
        (invalid_edges, "invalid flow edges"),
        (cross_case, "cross-case flows"),
        (orphan_endpoints, "orphan endpoints"),
        (forbidden, "forbidden metadata fields"),
    ):
        if count:
            errors.append(f"{label}: {count}")
    return {
        "schema_version": MG2B_MULTILANG_SCHEMA_VERSION,
        "status": "valid" if not errors else "invalid",
        "flow_count": len(flows), "evidence_count": len(evidence),
        "delta_edge_count": len(edges),
        "flow_counts_by_language": dict(sorted(Counter(str(row["language_id"]) for row in flows).items())),
        "flow_status_counts": dict(sorted(Counter(str(row["flow_status"]) for row in flows).items())),
        "source_type_counts": dict(sorted(Counter(str(row["source_operation_type"]) for row in flows).items())),
        "sink_type_counts": dict(sorted(Counter(str(row["sink_operation_type"]) for row in flows).items())),
        "source_sink_type_counts": dict(sorted(Counter(f"{row['source_operation_type']}->{row['sink_operation_type']}" for row in flows).items())),
        "duplicate_flow_id_count": duplicate_flows,
        "duplicate_evidence_id_count": duplicate_evidence,
        "duplicate_edge_id_count": duplicate_edges,
        "invalid_flow_count": invalid_flows,
        "invalid_evidence_count": invalid_evidence,
        "invalid_edge_count": invalid_edges,
        "cross_case_flow_count": cross_case,
        "orphan_endpoint_count": orphan_endpoints,
        "forbidden_field_occurrence_count": forbidden,
        "errors": errors,
    }


def validate_mg2b_multilang_directory(
    mg2b_dir: Path, *, mg1_multilang_dir: Path | None = None,
    mg2a_multilang_dir: Path | None = None,
) -> dict[str, Any]:
    mg2b_dir = mg2b_dir.expanduser().resolve()
    required = {name: mg2b_dir / name for name in (*ARTIFACT_NAMES, "flow_manifest.json", "flow_validation.json")}
    missing = [str(path) for path in required.values() if not path.is_file()]
    if missing:
        raise FileNotFoundError("missing MG2B multilingual artifacts: " + ", ".join(missing))
    if pq.ParquetFile(required["flow_candidates.parquet"]).schema_arrow != FLOW_SCHEMA:
        raise ValueError("flow_candidates.parquet schema mismatch")
    if pq.ParquetFile(required["flow_evidence.parquet"]).schema_arrow != EVIDENCE_SCHEMA:
        raise ValueError("flow_evidence.parquet schema mismatch")
    if pq.ParquetFile(required["flow_edges.parquet"]).schema_arrow != EDGE_SCHEMA:
        raise ValueError("flow_edges.parquet schema mismatch")
    manifest = _json(required["flow_manifest.json"])
    if manifest.get("schema_version") != MG2B_MULTILANG_SCHEMA_VERSION:
        raise ValueError("unsupported MG2B multilingual schema")
    if manifest.get("rule_version") != MG2B_MULTILANG_RULE_VERSION:
        raise ValueError("unexpected MG2B multilingual rule version")
    mg1_dir = (mg1_multilang_dir or Path(str(manifest["input_directories"]["mg1_multilang"]))).expanduser().resolve()
    mg2a_dir = (mg2a_multilang_dir or Path(str(manifest["input_directories"]["mg2a_multilang"]))).expanduser().resolve()
    if Path(str(manifest["input_directories"]["mg1_multilang"])).expanduser().resolve() != mg1_dir:
        raise ValueError("MG1 input path differs from the manifest-bound input")
    if Path(str(manifest["input_directories"]["mg2a_multilang"])).expanduser().resolve() != mg2a_dir:
        raise ValueError("MG2A input path differs from the manifest-bound input")
    mg2a_report = validate_mg2a_multilang_directory(mg2a_dir, mg1_multilang_dir=mg1_dir)
    mg1_report = {"status": mg2a_report.get("mg1_input_validation_status")}
    mg1_manifest = _json(mg1_dir / "graph_manifest.json")
    mg2a_manifest = _json(mg2a_dir / "operation_manifest.json")
    if mg1_manifest.get("schema_version") != MG1_MULTILANG_GRAPH_SCHEMA_VERSION:
        raise ValueError("MG2B multilingual requires MG1 v2.1 exactly")
    if mg2a_manifest.get("schema_version") != MG2A_MULTILANG_SCHEMA_VERSION or mg2a_manifest.get("catalog_version") != MG2A_MULTILANG_CATALOG_VERSION:
        raise ValueError("MG2B multilingual requires MG2A multilingual v2")
    if Path(str(mg2a_manifest["input_directories"]["mg1_multilang"])).expanduser().resolve() != mg1_dir:
        raise ValueError("MG2A provenance does not identify the supplied MG1 directory")

    expected_sources = {
        "mg1_manifest": mg1_dir / "graph_manifest.json",
        "mg1_graph_nodes": mg1_dir / "graph_nodes.parquet",
        "mg1_graph_edges": mg1_dir / "graph_edges.parquet",
        "mg1_callsites": mg1_dir / "callsites.parquet",
        "mg1_file_coverage": mg1_dir / "file_coverage.parquet",
        "mg2a_manifest": mg2a_dir / "operation_manifest.json",
        "mg2a_operations": mg2a_dir / "operations.parquet",
    }
    errors: list[str] = []
    if set(manifest.get("source_artifacts", {})) != set(expected_sources) | {"canonical_archive", "p1_file_features", "mg2b_v1_manifest", "mg2b_v1_flows"}:
        errors.append("manifest source artifact inventory mismatch")
    for name, path in expected_sources.items():
        metadata = manifest.get("source_artifacts", {}).get(name, {})
        if Path(str(metadata.get("path", ""))).expanduser().resolve() != path.resolve() or sha256_file(path) != metadata.get("sha256"):
            errors.append(f"source artifact mismatch: {name}")
    special_sources = {
        "canonical_archive": Path(str(mg1_manifest["source_artifacts"]["canonical_archive"]["path"])).expanduser().resolve(),
        "p1_file_features": Path(str(mg1_manifest["source_artifacts"]["p1_file_features"]["path"])).expanduser().resolve(),
        "mg2b_v1_manifest": Path(str(manifest["source_artifacts"]["mg2b_v1_manifest"].get("path", ""))).expanduser().resolve(),
        "mg2b_v1_flows": Path(str(manifest["source_artifacts"]["mg2b_v1_flows"].get("path", ""))).expanduser().resolve(),
    }
    for name, path in special_sources.items():
        metadata = manifest.get("source_artifacts", {}).get(name, {})
        if (
            not path.is_file()
            or Path(str(metadata.get("path", ""))).expanduser().resolve() != path
            or sha256_file(path) != metadata.get("sha256")
        ):
            errors.append(f"source artifact mismatch: {name}")
    mg2b_v1_dir = Path(str(manifest["input_directories"]["mg2b_python_v1"])).expanduser().resolve()
    if special_sources["mg2b_v1_manifest"].parent != mg2b_v1_dir or special_sources["mg2b_v1_flows"].parent != mg2b_v1_dir:
        errors.append("MG2B v1 source paths disagree with input_directories")
    try:
        v1_report = validate_mg2b_directory(mg2b_v1_dir)
    except (FileNotFoundError, ValueError) as exc:
        errors.append(f"MG2B v1 compatibility validation failed: {type(exc).__name__}")
        v1_report = {"status": "invalid"}
    if set(manifest.get("output_artifacts", {})) != set(ARTIFACT_NAMES):
        errors.append("manifest output artifact inventory mismatch")
    for name, metadata in manifest.get("output_artifacts", {}).items():
        path = mg2b_dir / name
        if not path.is_file() or sha256_file(path) != metadata.get("sha256") or path.stat().st_size != metadata.get("size_bytes"):
            errors.append(f"output artifact hash/size mismatch: {name}")

    flows = pq.read_table(required["flow_candidates.parquet"]).to_pylist()
    evidence = pq.read_table(required["flow_evidence.parquet"]).to_pylist()
    edges = pq.read_table(required["flow_edges.parquet"]).to_pylist()
    operations = pq.read_table(mg2a_dir / "operations.parquet").to_pylist()
    report = validate_multilang_flow_rows(flows, evidence, edges, operations)
    errors.extend(report["errors"])
    coverage = _csv(required["flow_coverage.csv"], FILE_COVERAGE_COLUMNS)
    language_coverage = _csv(required["language_flow_coverage.csv"], LANGUAGE_COVERAGE_COLUMNS)
    status_distribution = _csv(required["flow_status_distribution.csv"], DISTRIBUTION_COLUMNS)
    pair_distribution = _csv(required["source_sink_type_distribution.csv"], DISTRIBUTION_COLUMNS)
    limitations = _csv(required["analysis_limitations.csv"], LIMITATION_COLUMNS)
    review = _csv(required["flow_review_queue.csv"], REVIEW_QUEUE_COLUMNS)
    if sum(int(row["flow_candidate_count"]) for row in coverage) != len(flows): errors.append("file coverage flow total mismatch")
    if sum(int(row["flow_candidate_count"]) for row in language_coverage) != len(flows): errors.append("language coverage flow total mismatch")
    if sum(int(row["count"]) for row in status_distribution) != len(flows): errors.append("status distribution total mismatch")
    if sum(int(row["count"]) for row in pair_distribution) != len(flows): errors.append("source/sink distribution total mismatch")
    if any(row["human_verdict"] or row["reviewer_id"] or row["review_notes"] for row in review): errors.append("review queue contains fabricated human fields")
    if manifest.get("artifact_counts", {}).get("flow_candidates") != len(flows): errors.append("manifest flow count mismatch")
    for field in ("contains_runtime_behavior", "contains_malicious_labels", "contains_predicted_risk_edges", "mg2b_v1_modified", "mg3_regenerated"):
        if manifest.get(field) is not False: errors.append(f"manifest must declare {field}=false")
    if manifest.get("not_observed_is_proof_of_safety") is not False: errors.append("manifest must deny safety inference from missing flows")
    stored = _json(required["flow_validation.json"])
    if stored.get("status") != "valid": errors.append("stored validation is not valid")
    forbidden = _forbidden_count(manifest)
    if forbidden: errors.append(f"manifest contains forbidden metadata fields: {forbidden}")
    report.update({
        "mg1_input_validation_status": mg1_report.get("status"),
        "mg2a_input_validation_status": mg2a_report.get("status"),
        "mg2b_v1_validation_status": v1_report.get("status"),
        "coverage_row_count": len(coverage),
        "language_coverage_row_count": len(language_coverage),
        "limitation_row_count": len(limitations),
        "review_queue_count": len(review),
        "errors": errors,
        "status": "valid" if not errors else "invalid",
    })
    if errors:
        raise ValueError("MG2B multilingual validation failed: " + "; ".join(errors))
    return report

