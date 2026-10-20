"""Build compact MG2A operation artifacts from immutable MG1/P1 evidence."""
from __future__ import annotations

import ast
import csv
import hashlib
import json
import platform
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .builder import _check_output_path
from .contracts import EDGE_SCHEMA, NODE_SCHEMA, EdgeType, NodeType, ProvenanceLevel, versioned_attributes, versioned_stable_id
from .mg2_contracts import AnalysisStatus, MG2A_CATALOG_VERSION, MG2A_SCHEMA_VERSION, MG2A_TOOL_VERSION, OPERATION_COVERAGE_COLUMNS, OPERATION_SCHEMA, ResolutionStatus
from .mg2_operations import extract_operations_from_source
from .mg2_validation import validate_operation_rows
from .p1_adapter import P1SchemaError, sha256_file


_P1_COLUMNS = ("case_id", "archive_path", "relative_path", "extension", "size_bytes", "sha256", "decode_status", "static_analysis_status")


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _load_manifest(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} is not a JSON object")
    return value


def _selected_cases(mg1_dir: Path, limit_cases: int | None) -> tuple[str, ...]:
    cases: list[str] = []
    parquet = pq.ParquetFile(mg1_dir / "graph_nodes.parquet")
    for batch in parquet.iter_batches(columns=["case_id", "node_type"], batch_size=65536):
        cases.extend(str(row["case_id"]) for row in batch.to_pylist() if row["node_type"] == NodeType.SKILL.value)
    unique = sorted(set(cases))
    return tuple(unique[:limit_cases] if limit_cases is not None else unique)


def _load_call_index(mg1_dir: Path, selected: set[str]) -> tuple[dict[tuple[str, str], dict[tuple[int, int, int, int | None], str]], dict[str, str]]:
    index: dict[tuple[str, str], dict[tuple[int, int, int, int | None], str]] = defaultdict(dict)
    call_cases: dict[str, str] = {}
    parquet = pq.ParquetFile(mg1_dir / "graph_nodes.parquet")
    for batch in parquet.iter_batches(columns=["node_id", "case_id", "node_type", "relative_path", "attributes_json"], batch_size=32768):
        for row in batch.to_pylist():
            case_id = str(row["case_id"])
            if case_id not in selected or row["node_type"] != NodeType.AST_ENTITY.value:
                continue
            attributes = json.loads(row["attributes_json"])
            if attributes.get("ast_kind") != "Call":
                continue
            key = (int(attributes["line_start"]), int(attributes["line_end"]), int(attributes["column_start"]), int(attributes["column_end"]) if attributes.get("column_end") is not None else None)
            file_key = (case_id, str(row["relative_path"]))
            if key in index[file_key]:
                raise ValueError(f"MG1 has duplicate Call span for {file_key}: {key}")
            node_id = str(row["node_id"])
            index[file_key][key] = node_id
            call_cases[node_id] = case_id
    return dict(index), call_cases


def _load_p1_files(p1_dir: Path, selected: set[str]) -> list[dict[str, Any]]:
    path = p1_dir / "file_features.parquet"
    schema = pq.ParquetFile(path).schema_arrow
    missing = [name for name in _P1_COLUMNS if name not in schema.names]
    if missing:
        raise P1SchemaError("file_features.parquet is missing MG2A columns: " + ", ".join(missing))
    rows = pq.read_table(path, columns=list(_P1_COLUMNS)).to_pylist()
    output = [row for row in rows if str(row["case_id"]) in selected]
    keys = [(row["case_id"], row["relative_path"]) for row in output]
    if len(keys) != len(set(keys)):
        raise P1SchemaError("file_features.parquet has duplicate selected file keys")
    return sorted(output, key=lambda row: (row["case_id"], row["relative_path"]))


def _delta_node(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "node_id": row["operation_id"], "case_id": row["case_id"], "node_type": NodeType.OPERATION.value,
        "relative_path": row["relative_path"],
        "attributes_json": versioned_attributes(MG2A_SCHEMA_VERSION, operation_type=row["operation_type"], callee_symbol=row["callee_symbol"], resolved_api_symbol=row["resolved_api_symbol"], resolution_status=row["resolution_status"], analysis_status=row["analysis_status"], catalog_version=row["catalog_version"], line_start=row["line_start"], line_end=row["line_end"], column_start=row["column_start"], column_end=row["column_end"], argument_summary=json.loads(row["argument_summary"]), relationship_semantics="static_callsite_operation_candidate"),
        "evidence_ref": row["evidence_ref"],
    }


def _delta_edge(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "edge_id": versioned_stable_id(MG2A_SCHEMA_VERSION, "edge", case_id=row["case_id"], edge_type=EdgeType.AST_REPRESENTS_OPERATION.value, source_node_id=row["ast_entity_id"], target_node_id=row["operation_id"]),
        "case_id": row["case_id"], "source_node_id": row["ast_entity_id"], "target_node_id": row["operation_id"],
        "edge_type": EdgeType.AST_REPRESENTS_OPERATION.value, "evidence_ref": row["evidence_ref"],
        "provenance_level": ProvenanceLevel.STATIC_OPERATION.value,
        "attributes_json": versioned_attributes(MG2A_SCHEMA_VERSION, relationship_semantics="ast_callsite_is_classified_as_operation_candidate", analysis_status=row["analysis_status"]),
    }


def build_mg2a_operations(*, mg1_dir: Path, p1_dir: Path, archive_path: Path, output_dir: Path, limit_cases: int | None = None, max_source_bytes: int = 16_777_216, protected_dataset_root: Path | None = None) -> dict[str, Any]:
    if limit_cases is not None and limit_cases <= 0:
        raise ValueError("--limit-cases must be positive")
    if max_source_bytes <= 0:
        raise ValueError("--max-source-bytes must be positive")
    mg1_dir, p1_dir, archive_path = mg1_dir.resolve(), p1_dir.resolve(), archive_path.resolve()
    protected = protected_dataset_root.resolve() if protected_dataset_root else (Path.cwd() / "Project" / "Dataset").resolve()
    output_dir = _check_output_path(output_dir, protected, p1_dir)
    for path in (mg1_dir / "graph_nodes.parquet", mg1_dir / "graph_manifest.json", mg1_dir / "graph_validation.json", p1_dir / "file_features.parquet", p1_dir / "dataset_manifest.json", archive_path):
        if not path.is_file():
            raise FileNotFoundError(path)
    mg1_manifest = _load_manifest(mg1_dir / "graph_manifest.json")
    if mg1_manifest.get("schema_version") != "mg1_graph_v1":
        raise ValueError("MG2A requires an MG1 graph")
    if _load_manifest(mg1_dir / "graph_validation.json").get("status") != "valid":
        raise ValueError("MG2A requires a valid MG1 graph")
    observed_archive_hash = sha256_file(archive_path)
    expected_archive_hash = mg1_manifest.get("source_artifacts", {}).get("canonical_archive", {}).get("sha256")
    if observed_archive_hash != expected_archive_hash:
        raise ValueError("Canonical archive SHA-256 does not match MG1 provenance")
    p1_hash = sha256_file(p1_dir / "file_features.parquet")
    if p1_hash != mg1_manifest.get("source_artifacts", {}).get("p1_file_features", {}).get("sha256"):
        raise ValueError("P1 file_features SHA-256 does not match MG1 provenance")

    selected_ids = _selected_cases(mg1_dir, limit_cases)
    selected = set(selected_ids)
    call_index, call_cases = _load_call_index(mg1_dir, selected)
    files = _load_p1_files(p1_dir, selected)
    operations: list[dict[str, Any]] = []
    per_case: dict[str, Counter[str]] = defaultdict(Counter)
    archive_names: Counter[str]
    with zipfile.ZipFile(archive_path, "r") as archive:
        archive_names = Counter(info.filename for info in archive.infolist())
        for row in files:
            if row["extension"] != ".py":
                continue
            case_id, relative_path = str(row["case_id"]), str(row["relative_path"])
            counters = per_case[case_id]
            counters["python_file_count"] += 1
            if row["decode_status"] != "decoded" or row["static_analysis_status"] != "python_ast_parsed":
                if row["static_analysis_status"] == "python_ast_parse_error": counters["ast_parse_error_file_count"] += 1
                else: counters["ast_not_available_file_count"] += 1
                continue
            info = archive.getinfo(str(row["archive_path"])) if archive_names[str(row["archive_path"])] == 1 else None
            if info is None:
                raise ValueError(f"Expected one archive member for {case_id}/{relative_path}")
            if info.file_size != row["size_bytes"]:
                raise ValueError(f"Archive size mismatch for {case_id}/{relative_path}")
            if info.file_size > max_source_bytes:
                counters["ast_not_available_file_count"] += 1
                continue
            data = archive.read(info)
            if hashlib.sha256(data).hexdigest() != row["sha256"]:
                raise ValueError(f"Archive bytes do not match P1 SHA-256 for {case_id}/{relative_path}")
            text = data.decode("utf-8")
            try:
                rows, stats = extract_operations_from_source(case_id=case_id, relative_path=relative_path, file_sha256=str(row["sha256"]), text=text, call_ids=call_index.get((case_id, relative_path), {}))
            except (SyntaxError, ValueError, MemoryError, RecursionError) as exc:
                raise ValueError(f"MG2A parse failed for P1-parsed file {case_id}/{relative_path}: {type(exc).__name__}") from exc
            counters["ast_available_file_count"] += 1
            counters.update(stats)
            operations.extend(rows)

    operations.sort(key=lambda row: (row["case_id"], row["relative_path"], row["line_start"], row["column_start"], row["operation_type"], row["operation_id"]))
    nodes = [_delta_node(row) for row in operations]
    edges = [_delta_edge(row) for row in operations]
    operations_by_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in operations:
        operations_by_case[str(row["case_id"])].append(row)
    coverage: list[dict[str, Any]] = []
    for case_id in selected_ids:
        counter = per_case[case_id]
        case_operations = operations_by_case[case_id]
        counter["operation_count"] = len(case_operations)
        counter["resolved_operation_count"] = sum(row["analysis_status"] == AnalysisStatus.STATICALLY_RESOLVED.value for row in case_operations)
        counter["approximate_operation_count"] = sum(row["analysis_status"] == AnalysisStatus.APPROXIMATE_CATEGORY.value for row in case_operations)
        counter["unresolved_operation_count"] = sum(row["analysis_status"] == AnalysisStatus.POSSIBLE_BUT_UNRESOLVED.value for row in case_operations)
        coverage.append({field: case_id if field == "case_id" else counter[field] for field in OPERATION_COVERAGE_COLUMNS})
    validation = validate_operation_rows(operations, nodes, edges, call_cases)
    if validation["status"] != "valid":
        raise ValueError("MG2A construction failed validation: " + "; ".join(validation["errors"]))
    output_dir.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(operations, schema=OPERATION_SCHEMA), output_dir / "operations.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(nodes, schema=NODE_SCHEMA), output_dir / "operation_nodes.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(edges, schema=EDGE_SCHEMA), output_dir / "operation_edges.parquet", compression="zstd")
    with (output_dir / "operation_coverage.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(OPERATION_COVERAGE_COLUMNS)); writer.writeheader(); writer.writerows(coverage)
    output_artifacts = {
        name: {"sha256": sha256_file(output_dir / name), "size_bytes": (output_dir / name).stat().st_size}
        for name in ("operations.parquet", "operation_nodes.parquet", "operation_edges.parquet", "operation_coverage.csv")
    }
    manifest = {
        "schema_version": MG2A_SCHEMA_VERSION, "catalog_version": MG2A_CATALOG_VERSION,
        "tool": {"name": "kltn-auditor-mg2a", "version": MG2A_TOOL_VERSION}, "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {"mg1_graph": str(mg1_dir), "p1_artifacts": str(p1_dir)},
        "source_artifacts": {"canonical_archive": {"sha256": observed_archive_hash, "size_bytes": archive_path.stat().st_size}, "mg1_graph_nodes": {"sha256": sha256_file(mg1_dir / "graph_nodes.parquet")}, "mg1_manifest": {"sha256": sha256_file(mg1_dir / "graph_manifest.json")}, "p1_file_features": {"sha256": p1_hash}},
        "output_artifacts": output_artifacts,
        "run_options": {"selected_case_count": len(selected_ids), "case_selection": "sorted_mg1_case_id_prefix" if limit_cases else "all_mg1_cases", "limit_cases": limit_cases, "max_source_bytes": max_source_bytes, "source_handling": "read_only_zip_bytes"},
        "environment": {"python": platform.python_version(), "platform": platform.platform(), "pyarrow": pa.__version__},
        "artifact_counts": {"operations": len(operations), "operation_nodes": len(nodes), "operation_edges": len(edges)},
        "validation_status": validation["status"], "errors": [], "contains_behavioral_dataflow_edges": False, "contains_predicted_risk_edges": False, "network_categories_are_approximate": True,
    }
    _write_json(output_dir / "operation_manifest.json", manifest)
    _write_json(output_dir / "operation_validation.json", validation)
    return {"output_dir": str(output_dir), "selected_case_count": len(selected_ids), "operation_count": len(operations), "operation_counts_by_type": validation["operation_counts_by_type"], "resolution_status_counts": validation["resolution_status_counts"], "validation_status": validation["status"]}
