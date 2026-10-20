"""Build compact MG2B def-use candidates from immutable MG2A/source evidence."""
from __future__ import annotations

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
from .contracts import EDGE_SCHEMA, EdgeType, ProvenanceLevel, versioned_attributes, versioned_stable_id
from .mg2_contracts import OPERATION_SCHEMA
from .mg2_dataflow import AnalysisBudgetExceeded, SINK_TYPES, SOURCE_TYPES, analyze_source_dataflow
from .mg2b_contracts import DATAFLOW_COVERAGE_COLUMNS, DATAFLOW_SCHEMA, FlowStatus, MG2B_SCHEMA_VERSION, MG2B_TOOL_VERSION
from .mg2b_validation import validate_dataflow_rows
from .p1_adapter import P1SchemaError, sha256_file


_P1_COLUMNS = ("case_id", "archive_path", "relative_path", "extension", "size_bytes", "sha256", "decode_status", "static_analysis_status")


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict): raise ValueError(f"{path.name} is not a JSON object")
    return value


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _case_ids(mg2a_dir: Path) -> tuple[str, ...]:
    with (mg2a_dir / "operation_coverage.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    ids = [str(row["case_id"]) for row in rows]
    if len(ids) != len(set(ids)): raise ValueError("MG2A coverage has duplicate case IDs")
    return tuple(sorted(ids))


def _load_p1_files(p1_dir: Path, selected: set[str]) -> dict[tuple[str, str], dict[str, Any]]:
    path = p1_dir / "file_features.parquet"
    schema = pq.ParquetFile(path).schema_arrow
    missing = [name for name in _P1_COLUMNS if name not in schema.names]
    if missing: raise P1SchemaError("file_features.parquet is missing MG2B columns: " + ", ".join(missing))
    rows = pq.read_table(path, columns=list(_P1_COLUMNS)).to_pylist()
    output = {(str(row["case_id"]), str(row["relative_path"])): row for row in rows if str(row["case_id"]) in selected}
    if len(output) != sum(str(row["case_id"]) in selected for row in rows): raise P1SchemaError("duplicate selected P1 file keys")
    return output


def _flow_edge(flow: dict[str, Any]) -> dict[str, Any]:
    return {
        "edge_id": versioned_stable_id(MG2B_SCHEMA_VERSION, "edge", case_id=flow["case_id"], edge_type=EdgeType.STATIC_DATA_DEPENDENCY.value, source_node_id=flow["source_operation_id"], target_node_id=flow["sink_operation_id"], flow_id=flow["flow_id"]),
        "case_id": flow["case_id"],
        "source_node_id": flow["source_operation_id"],
        "target_node_id": flow["sink_operation_id"],
        "edge_type": EdgeType.STATIC_DATA_DEPENDENCY.value,
        "evidence_ref": f"mg2b:flow:{flow['flow_id']}",
        "provenance_level": ProvenanceLevel.STATIC_DATAFLOW.value,
        "attributes_json": versioned_attributes(MG2B_SCHEMA_VERSION, flow_id=flow["flow_id"], flow_status=flow["flow_status"], flow_kind=flow["flow_kind"], relationship_semantics="intraprocedural_static_def_use_dependency"),
    }


def build_mg2b_dataflow(
    *,
    mg2a_dir: Path,
    p1_dir: Path,
    archive_path: Path,
    output_dir: Path,
    max_source_bytes: int = 16_777_216,
    max_statements_per_scope: int = 10_000,
    max_flows_per_file: int = 10_000,
    protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    for value, name in ((max_source_bytes, "--max-source-bytes"), (max_statements_per_scope, "--max-statements-per-scope"), (max_flows_per_file, "--max-flows-per-file")):
        if value <= 0: raise ValueError(f"{name} must be positive")
    mg2a_dir, p1_dir, archive_path = mg2a_dir.resolve(), p1_dir.resolve(), archive_path.resolve()
    protected = protected_dataset_root.resolve() if protected_dataset_root else (Path.cwd() / "Project" / "Dataset").resolve()
    output_dir = _check_output_path(output_dir, protected, p1_dir)
    required = [mg2a_dir / name for name in ("operations.parquet", "operation_coverage.csv", "operation_manifest.json", "operation_validation.json")]
    required += [p1_dir / "file_features.parquet", archive_path]
    missing = [str(path) for path in required if not path.is_file()]
    if missing: raise FileNotFoundError("Missing MG2B inputs: " + ", ".join(missing))
    mg2a_manifest = _load_json(mg2a_dir / "operation_manifest.json")
    if mg2a_manifest.get("schema_version") != "mg2a_operations_v1" or _load_json(mg2a_dir / "operation_validation.json").get("status") != "valid":
        raise ValueError("MG2B requires valid MG2A artifacts")
    operations_path = mg2a_dir / "operations.parquet"
    if pq.ParquetFile(operations_path).schema_arrow.names != OPERATION_SCHEMA.names: raise ValueError("MG2A operation schema mismatch")
    expected_operation_hash = mg2a_manifest.get("output_artifacts", {}).get("operations.parquet", {}).get("sha256")
    if sha256_file(operations_path) != expected_operation_hash: raise ValueError("MG2A operations hash mismatch")
    observed_archive_hash = sha256_file(archive_path)
    if observed_archive_hash != mg2a_manifest.get("source_artifacts", {}).get("canonical_archive", {}).get("sha256"):
        raise ValueError("Canonical archive hash does not match MG2A provenance")
    p1_hash = sha256_file(p1_dir / "file_features.parquet")
    if p1_hash != mg2a_manifest.get("source_artifacts", {}).get("p1_file_features", {}).get("sha256"):
        raise ValueError("P1 file-feature hash does not match MG2A provenance")

    case_ids = _case_ids(mg2a_dir)
    selected = set(case_ids)
    operations = pq.read_table(operations_path).to_pylist()
    if any(str(row["case_id"]) not in selected for row in operations): raise ValueError("MG2A operation has no coverage case")
    operations_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in operations: operations_by_file[(str(row["case_id"]), str(row["relative_path"]))].append(row)
    p1_files = _load_p1_files(p1_dir, selected)
    missing_file_keys = sorted(set(operations_by_file) - set(p1_files))
    if missing_file_keys: raise ValueError(f"MG2A operations reference missing P1 files: {missing_file_keys[:3]}")

    flows: list[dict[str, Any]] = []
    per_case: dict[str, Counter[str]] = defaultdict(Counter)
    for row in operations:
        counter = per_case[str(row["case_id"])]
        counter["operation_count"] += 1
        counter["source_operation_count"] += row["operation_type"] in SOURCE_TYPES
        counter["sink_operation_count"] += row["operation_type"] in SINK_TYPES
    with zipfile.ZipFile(archive_path, "r") as archive:
        names = Counter(info.filename for info in archive.infolist())
        for file_key in sorted(operations_by_file):
            case_id, relative_path = file_key
            counter = per_case[case_id]
            counter["eligible_file_count"] += 1
            row = p1_files[file_key]
            if row["extension"] != ".py" or row["decode_status"] != "decoded" or row["static_analysis_status"] != "python_ast_parsed":
                counter["unsupported_construct_count"] += 1
                continue
            archive_name = str(row["archive_path"])
            if names[archive_name] != 1: raise ValueError(f"Expected one archive member for {case_id}/{relative_path}")
            info = archive.getinfo(archive_name)
            if info.file_size != row["size_bytes"]: raise ValueError(f"Archive size mismatch for {case_id}/{relative_path}")
            if info.file_size > max_source_bytes:
                counter["budget_exceeded_file_count"] += 1
                continue
            data = archive.read(info)
            if hashlib.sha256(data).hexdigest() != row["sha256"]: raise ValueError(f"Archive bytes do not match P1 for {case_id}/{relative_path}")
            try:
                file_flows, stats = analyze_source_dataflow(case_id=case_id, relative_path=relative_path, file_sha256=str(row["sha256"]), text=data.decode("utf-8"), operations=operations_by_file[file_key], max_statements_per_scope=max_statements_per_scope, max_flows_per_file=max_flows_per_file)
            except AnalysisBudgetExceeded:
                counter["budget_exceeded_file_count"] += 1
                continue
            except (SyntaxError, UnicodeDecodeError, ValueError, MemoryError, RecursionError) as exc:
                raise ValueError(f"MG2B analysis failed for P1-parsed file {case_id}/{relative_path}: {type(exc).__name__}") from exc
            counter["analyzed_file_count"] += 1
            counter["unsupported_construct_count"] += stats["unsupported_construct_count"]
            counter["not_observed_scope_count"] += stats["scope_count"] - stats["scope_with_flow_count"]
            flows.extend(file_flows)

    flows.sort(key=lambda row: (row["case_id"], row["source_operation_id"], row["sink_operation_id"], row["flow_id"]))
    edges = [_flow_edge(row) for row in flows]
    for flow in flows:
        counter = per_case[str(flow["case_id"])]
        counter["flow_candidate_count"] += 1
        if flow["flow_status"] == FlowStatus.STATICALLY_SUPPORTED.value: counter["statically_supported_flow_count"] += 1
        elif flow["flow_status"] == FlowStatus.POSSIBLE_BUT_UNRESOLVED.value: counter["possible_but_unresolved_flow_count"] += 1
        elif flow["flow_status"] == FlowStatus.UNSUPPORTED.value: counter["unsupported_flow_count"] += 1
    coverage = []
    for case_id in case_ids:
        counter = per_case[case_id]
        if counter["eligible_file_count"] == 0: counter["not_observed_scope_count"] = 1
        coverage.append({name: case_id if name == "case_id" else counter[name] for name in DATAFLOW_COVERAGE_COLUMNS})
    validation = validate_dataflow_rows(flows, edges, operations)
    if validation["status"] != "valid": raise ValueError("MG2B construction failed validation: " + "; ".join(validation["errors"]))
    output_dir.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(flows, schema=DATAFLOW_SCHEMA), output_dir / "dataflow_candidates.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(edges, schema=EDGE_SCHEMA), output_dir / "dataflow_edges.parquet", compression="zstd")
    with (output_dir / "dataflow_coverage.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(DATAFLOW_COVERAGE_COLUMNS)); writer.writeheader(); writer.writerows(coverage)
    output_artifacts = {name: {"sha256": sha256_file(output_dir / name), "size_bytes": (output_dir / name).stat().st_size} for name in ("dataflow_candidates.parquet", "dataflow_edges.parquet", "dataflow_coverage.csv")}
    manifest = {
        "schema_version": MG2B_SCHEMA_VERSION, "tool": {"name": "kltn-auditor-mg2b", "version": MG2B_TOOL_VERSION}, "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {"mg2a_operations": str(mg2a_dir), "p1_artifacts": str(p1_dir)},
        "source_artifacts": {"canonical_archive": {"sha256": observed_archive_hash, "size_bytes": archive_path.stat().st_size}, "mg2a_operations": {"sha256": sha256_file(operations_path), "row_count": len(operations)}, "mg2a_manifest": {"sha256": sha256_file(mg2a_dir / "operation_manifest.json")}, "p1_file_features": {"sha256": p1_hash}},
        "output_artifacts": output_artifacts,
        "run_options": {"selected_case_count": len(case_ids), "case_selection": "inherited_from_mg2a", "analysis_scope": "python_intraprocedural_per_file", "max_source_bytes": max_source_bytes, "max_statements_per_scope": max_statements_per_scope, "max_flows_per_file": max_flows_per_file},
        "environment": {"python": platform.python_version(), "platform": platform.platform(), "pyarrow": pa.__version__},
        "artifact_counts": {"dataflow_candidates": len(flows), "dataflow_edges": len(edges)},
        "validation_status": validation["status"], "errors": [], "supports_static_dataflow_edges": True, "contains_static_dataflow_edges": bool(flows), "contains_runtime_behavior": False, "contains_malicious_labels": False, "contains_predicted_risk_edges": False, "not_observed_is_proof_of_safety": False,
    }
    _write_json(output_dir / "dataflow_manifest.json", manifest)
    _write_json(output_dir / "dataflow_validation.json", validation)
    return {"output_dir": str(output_dir), "selected_case_count": len(case_ids), "flow_count": len(flows), "flow_status_counts": validation["flow_status_counts"], "validation_status": validation["status"]}
