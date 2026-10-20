"""Checkpoint D validation and the stable MG2-to-MG3 artifact interface."""
from __future__ import annotations

import csv
import json
import platform
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .builder import _check_output_path, _is_within
from .contracts import EDGE_SCHEMA, NODE_SCHEMA, EdgeType, NodeType
from .mg2_contracts import MG2A_SCHEMA_VERSION, OPERATION_SCHEMA
from .mg2_validation import validate_mg2a_directory
from .mg2_policy import TrustedPolicy, load_policy
from .mg2b_contracts import DATAFLOW_SCHEMA, MG2B_SCHEMA_VERSION
from .mg2b_validation import validate_mg2b_directory
from .mg2c_contracts import ASSESSMENT_SCHEMA, MG2C_SCHEMA_VERSION
from .mg2c_validation import validate_mg2c_directory
from .p1_adapter import sha256_file


MG2_INTEGRATION_SCHEMA_VERSION = "mg2_integration_v1"
MG3_INPUT_INTERFACE_VERSION = "mg3_input_interface_v1"
MG2_INTEGRATION_TOOL_VERSION = "0.1.0"

MG2_COVERAGE_SUMMARY_COLUMNS = (
    "case_id",
    "python_file_count",
    "ast_available_file_count",
    "ast_parse_error_file_count",
    "callsite_count",
    "operation_count",
    "resolved_operation_count",
    "approximate_operation_count",
    "unresolved_operation_count",
    "source_operation_count",
    "sink_operation_count",
    "analyzed_file_count",
    "budget_exceeded_file_count",
    "unsupported_construct_count",
    "flow_candidate_count",
    "statically_supported_flow_count",
    "possible_but_unresolved_flow_count",
    "not_observed_scope_count",
    "policy_available_operation_count",
    "permitted_count",
    "prohibited_count",
    "potentially_prohibited_count",
    "policy_unresolved_count",
    "not_applicable_count",
)


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} is not a JSON object")
    return value


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _read_coverage(path: Path) -> dict[str, dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    result = {str(row["case_id"]): row for row in rows}
    if len(result) != len(rows):
        raise ValueError(f"Duplicate case_id values in {path.name}")
    return result


def _schema_fields(schema: pa.Schema) -> list[dict[str, Any]]:
    return [
        {"name": field.name, "type": str(field.type), "nullable": field.nullable}
        for field in schema
    ]


def _artifact(path: Path, *, row_count: int | None = None) -> dict[str, Any]:
    value: dict[str, Any] = {
        "path": str(path.resolve()),
        "sha256": sha256_file(path),
        "size_bytes": path.stat().st_size,
    }
    if row_count is not None:
        value["row_count"] = row_count
    return value


def _stage_size(directory: Path) -> int:
    return sum(path.stat().st_size for path in directory.iterdir() if path.is_file())


def _combined_coverage(
    mg2a_dir: Path, mg2b_dir: Path, mg2c_dir: Path
) -> list[dict[str, Any]]:
    a_rows = _read_coverage(mg2a_dir / "operation_coverage.csv")
    b_rows = _read_coverage(mg2b_dir / "dataflow_coverage.csv")
    c_rows = _read_coverage(mg2c_dir / "policy_coverage.csv")
    if not (set(a_rows) == set(b_rows) == set(c_rows)):
        raise ValueError("MG2A, MG2B, and MG2C selected case sets differ")
    result: list[dict[str, Any]] = []
    a_fields = {
        "python_file_count", "ast_available_file_count", "ast_parse_error_file_count",
        "callsite_count", "operation_count", "resolved_operation_count",
        "approximate_operation_count", "unresolved_operation_count",
    }
    b_fields = {
        "source_operation_count", "sink_operation_count", "analyzed_file_count",
        "budget_exceeded_file_count", "unsupported_construct_count", "flow_candidate_count",
        "statically_supported_flow_count", "possible_but_unresolved_flow_count",
        "not_observed_scope_count",
    }
    c_fields = {
        "policy_available_operation_count", "permitted_count", "prohibited_count",
        "potentially_prohibited_count", "not_applicable_count",
    }
    for case_id in sorted(a_rows):
        row: dict[str, Any] = {"case_id": case_id}
        row.update({name: int(a_rows[case_id][name]) for name in a_fields})
        row.update({name: int(b_rows[case_id][name]) for name in b_fields})
        row.update({name: int(c_rows[case_id][name]) for name in c_fields})
        row["policy_unresolved_count"] = int(c_rows[case_id]["unresolved_count"])
        if int(a_rows[case_id]["operation_count"]) != int(b_rows[case_id]["operation_count"]):
            raise ValueError(f"MG2A/MG2B operation coverage differs for {case_id}")
        if int(a_rows[case_id]["operation_count"]) != int(c_rows[case_id]["operation_count"]):
            raise ValueError(f"MG2A/MG2C operation coverage differs for {case_id}")
        result.append({name: row[name] for name in MG2_COVERAGE_SUMMARY_COLUMNS})
    return result


def _validate_cross_stage(
    mg2a_dir: Path, mg2b_dir: Path, mg2c_dir: Path
) -> dict[str, Any]:
    a_manifest = _load_json(mg2a_dir / "operation_manifest.json")
    b_manifest = _load_json(mg2b_dir / "dataflow_manifest.json")
    c_manifest = _load_json(mg2c_dir / "policy_manifest.json")
    errors: list[str] = []
    operations_path = mg2a_dir / "operations.parquet"
    flows_path = mg2b_dir / "dataflow_candidates.parquet"
    operation_hash = sha256_file(operations_path)
    flow_hash = sha256_file(flows_path)
    if operation_hash != b_manifest.get("source_artifacts", {}).get("mg2a_operations", {}).get("sha256"):
        errors.append("MG2B is not bound to the supplied MG2A operations")
    if operation_hash != c_manifest.get("source_artifacts", {}).get("mg2a_operations", {}).get("sha256"):
        errors.append("MG2C is not bound to the supplied MG2A operations")
    if flow_hash != c_manifest.get("source_artifacts", {}).get("mg2b_dataflow_candidates", {}).get("sha256"):
        errors.append("MG2C is not bound to the supplied MG2B dataflow candidates")
    if sha256_file(mg2a_dir / "operation_manifest.json") != b_manifest.get("source_artifacts", {}).get("mg2a_manifest", {}).get("sha256"):
        errors.append("MG2B MG2A-manifest provenance mismatch")
    if sha256_file(mg2a_dir / "operation_manifest.json") != c_manifest.get("source_artifacts", {}).get("mg2a_manifest", {}).get("sha256"):
        errors.append("MG2C MG2A-manifest provenance mismatch")
    if sha256_file(mg2b_dir / "dataflow_manifest.json") != c_manifest.get("source_artifacts", {}).get("mg2b_manifest", {}).get("sha256"):
        errors.append("MG2C MG2B-manifest provenance mismatch")

    operations = pq.read_table(operations_path).to_pylist()
    op_nodes = pq.read_table(mg2a_dir / "operation_nodes.parquet").to_pylist()
    op_edges = pq.read_table(mg2a_dir / "operation_edges.parquet").to_pylist()
    flows = pq.read_table(flows_path).to_pylist()
    flow_edges = pq.read_table(mg2b_dir / "dataflow_edges.parquet").to_pylist()
    assessments = pq.read_table(mg2c_dir / "policy_assessments.parquet").to_pylist()
    assessment_nodes = pq.read_table(mg2c_dir / "policy_assessment_nodes.parquet").to_pylist()
    assessment_edges = pq.read_table(mg2c_dir / "policy_assessment_edges.parquet").to_pylist()

    operation_ids = {str(row["operation_id"]) for row in operations}
    assessment_ids = {str(row["assessment_id"]) for row in assessments}
    delta_node_ids = [str(row["node_id"]) for row in op_nodes + assessment_nodes]
    delta_edge_ids = [str(row["edge_id"]) for row in op_edges + flow_edges + assessment_edges]
    duplicate_node_count = len(delta_node_ids) - len(set(delta_node_ids))
    duplicate_edge_count = len(delta_edge_ids) - len(set(delta_edge_ids))
    if duplicate_node_count:
        errors.append(f"duplicate node IDs across MG2 deltas: {duplicate_node_count}")
    if duplicate_edge_count:
        errors.append(f"duplicate edge IDs across MG2 deltas: {duplicate_edge_count}")
    if operation_ids & assessment_ids:
        errors.append("operation and policy-assessment ID namespaces overlap")

    allowed_edges = {
        EdgeType.AST_REPRESENTS_OPERATION.value,
        EdgeType.STATIC_DATA_DEPENDENCY.value,
        EdgeType.POLICY_ASSESSES_OPERATION.value,
    }
    observed_edges = {str(row["edge_type"]) for row in op_edges + flow_edges + assessment_edges}
    if not observed_edges <= allowed_edges:
        errors.append("MG2 deltas contain an uncontracted edge type")
    if any(not str(row.get("evidence_ref") or "").strip() for row in op_edges + flow_edges + assessment_edges):
        errors.append("MG2 contains an edge without an evidence reference")

    case_by_node = {str(row["node_id"]): str(row["case_id"]) for row in op_nodes + assessment_nodes}
    cross_case_edges = 0
    for row in flow_edges + assessment_edges:
        source_case = case_by_node.get(str(row["source_node_id"]))
        target_case = case_by_node.get(str(row["target_node_id"]))
        if source_case != row["case_id"] or target_case != row["case_id"]:
            cross_case_edges += 1
    if cross_case_edges:
        errors.append(f"cross-case edges across MG2 deltas: {cross_case_edges}")

    coverage = _combined_coverage(mg2a_dir, mg2b_dir, mg2c_dir)
    operation_type_counts = Counter(str(row["operation_type"]) for row in operations)
    flow_status_counts = Counter(str(row["flow_status"]) for row in flows)
    assessment_state_counts = Counter(str(row["assessment_state"]) for row in assessments)
    return {
        "schema_version": MG2_INTEGRATION_SCHEMA_VERSION,
        "status": "valid" if not errors else "invalid",
        "selected_case_count": len(coverage),
        "operation_count": len(operations),
        "operation_counts_by_type": dict(sorted(operation_type_counts.items())),
        "flow_count": len(flows),
        "flow_status_counts": dict(sorted(flow_status_counts.items())),
        "assessment_count": len(assessments),
        "assessment_state_counts": dict(sorted(assessment_state_counts.items())),
        "delta_node_count": len(delta_node_ids),
        "delta_edge_count": len(delta_edge_ids),
        "duplicate_delta_node_id_count": duplicate_node_count,
        "duplicate_delta_edge_id_count": duplicate_edge_count,
        "cross_case_edge_count": cross_case_edges,
        "unsupported_construct_count": sum(row["unsupported_construct_count"] for row in coverage),
        "errors": errors,
        "coverage_rows": coverage,
    }


def validate_mg2_sources(
    *, mg1_dir: Path, mg2a_dir: Path, mg2b_dir: Path, mg2c_dir: Path,
    policy: TrustedPolicy | None = None,
) -> dict[str, Any]:
    """Validate every stage independently, then validate cross-stage compatibility."""
    stage_reports = {
        "mg2a": validate_mg2a_directory(mg2a_dir, mg1_dir),
        "mg2b": validate_mg2b_directory(mg2b_dir, mg2a_dir),
        "mg2c": validate_mg2c_directory(mg2c_dir, mg2a_dir, policy),
    }
    report = _validate_cross_stage(mg2a_dir, mg2b_dir, mg2c_dir)
    report["stage_validation"] = stage_reports
    if report["errors"]:
        raise ValueError("MG2 integration validation failed: " + "; ".join(report["errors"]))
    return report


def _mg3_contract(
    mg1_dir: Path, mg2a_dir: Path, mg2b_dir: Path, mg2c_dir: Path,
    report: dict[str, Any], policy: TrustedPolicy | None,
) -> dict[str, Any]:
    tables = {
        "mg1_ast_nodes": (mg1_dir / "graph_nodes.parquet", NODE_SCHEMA, "node_id", "external_base"),
        "operations": (mg2a_dir / "operations.parquet", OPERATION_SCHEMA, "operation_id", "mg2a"),
        "operation_nodes": (mg2a_dir / "operation_nodes.parquet", NODE_SCHEMA, "node_id", "mg2a_delta"),
        "operation_edges": (mg2a_dir / "operation_edges.parquet", EDGE_SCHEMA, "edge_id", "mg2a_delta"),
        "dataflow_candidates": (mg2b_dir / "dataflow_candidates.parquet", DATAFLOW_SCHEMA, "flow_id", "mg2b"),
        "dataflow_edges": (mg2b_dir / "dataflow_edges.parquet", EDGE_SCHEMA, "edge_id", "mg2b_delta"),
        "policy_assessments": (mg2c_dir / "policy_assessments.parquet", ASSESSMENT_SCHEMA, "assessment_id", "mg2c"),
        "policy_assessment_nodes": (mg2c_dir / "policy_assessment_nodes.parquet", NODE_SCHEMA, "node_id", "mg2c_delta"),
        "policy_assessment_edges": (mg2c_dir / "policy_assessment_edges.parquet", EDGE_SCHEMA, "edge_id", "mg2c_delta"),
    }
    table_contracts: dict[str, Any] = {}
    for name, (path, schema, primary_key, role) in tables.items():
        table_contracts[name] = {
            **_artifact(path, row_count=pq.ParquetFile(path).metadata.num_rows),
            "role": role,
            "format": "parquet",
            "primary_key": [primary_key],
            "schema": _schema_fields(schema),
        }
    return {
        "interface_version": MG3_INPUT_INTERFACE_VERSION,
        "source_schema_versions": {
            "mg2a": MG2A_SCHEMA_VERSION,
            "mg2b": MG2B_SCHEMA_VERSION,
            "mg2c": MG2C_SCHEMA_VERSION,
        },
        "selected_case_count": report["selected_case_count"],
        "tables": table_contracts,
        "join_contracts": [
            {"from": "operations.ast_entity_id", "to": "mg1_ast_nodes.node_id", "cardinality": "many-to-one"},
            {"from": "operation_nodes.node_id", "to": "operations.operation_id", "cardinality": "one-to-one"},
            {"from": "dataflow_candidates.source_operation_id", "to": "operations.operation_id", "cardinality": "many-to-one"},
            {"from": "dataflow_candidates.sink_operation_id", "to": "operations.operation_id", "cardinality": "many-to-one"},
            {"from": "policy_assessments.operation_id", "to": "operations.operation_id", "cardinality": "one-to-one"},
        ],
        "graph_contract": {
            "node_types_added_by_mg2": [NodeType.OPERATION.value, NodeType.POLICY_ASSESSMENT.value],
            "edge_types_added_by_mg2": [
                EdgeType.AST_REPRESENTS_OPERATION.value,
                EdgeType.STATIC_DATA_DEPENDENCY.value,
                EdgeType.POLICY_ASSESSES_OPERATION.value,
            ],
            "all_edges_are_case_local": True,
            "base_graph_is_referenced_not_copied": True,
        },
        "policy_binding": {
            "status": "trusted_policy_loaded" if policy else "not_provided",
            "sha256": policy.sha256 if policy else None,
        },
        "interpretation_constraints": [
            "Operations are static code evidence, not runtime observations.",
            "Dataflow edges are conservative intraprocedural def-use evidence only.",
            "A missing flow is not evidence that no runtime flow exists.",
            "Policy assessments are task-policy compatibility evidence, not malicious-intent labels.",
            "UNRESOLVED, POSSIBLE_BUT_UNRESOLVED, and NOT_OBSERVED states must remain distinct.",
            "MG3 must not reinterpret any MG2 edge as a predicted risk edge without a separate labeled method.",
        ],
    }


def build_mg2_integration(
    *, mg1_dir: Path, mg2a_dir: Path, mg2b_dir: Path, mg2c_dir: Path,
    output_dir: Path, policy_file: Path | None = None,
    protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    mg1_dir, mg2a_dir, mg2b_dir, mg2c_dir = (
        path.expanduser().resolve() for path in (mg1_dir, mg2a_dir, mg2b_dir, mg2c_dir)
    )
    protected = (protected_dataset_root or (Path.cwd() / "Project" / "Dataset")).resolve()
    output_dir = _check_output_path(output_dir, protected, mg2a_dir)
    for source in (mg1_dir, mg2b_dir, mg2c_dir):
        if _is_within(output_dir, source):
            raise ValueError(f"Refusing integration output inside immutable source directory: {source}")
    policy = load_policy(policy_file) if policy_file is not None else None
    report = validate_mg2_sources(
        mg1_dir=mg1_dir, mg2a_dir=mg2a_dir, mg2b_dir=mg2b_dir, mg2c_dir=mg2c_dir,
        policy=policy,
    )
    coverage = report.pop("coverage_rows")
    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / "mg2_coverage_summary.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(MG2_COVERAGE_SUMMARY_COLUMNS))
        writer.writeheader()
        writer.writerows(coverage)
    contract = _mg3_contract(mg1_dir, mg2a_dir, mg2b_dir, mg2c_dir, report, policy)
    _write_json(output_dir / "mg3_input_contract.json", contract)
    _write_json(output_dir / "mg2_integration_validation.json", report)
    output_names = (
        "mg2_coverage_summary.csv", "mg3_input_contract.json", "mg2_integration_validation.json"
    )
    manifest = {
        "schema_version": MG2_INTEGRATION_SCHEMA_VERSION,
        "tool": {"name": "kltn-auditor-mg2-integration", "version": MG2_INTEGRATION_TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {
            "mg1": str(mg1_dir), "mg2a": str(mg2a_dir),
            "mg2b": str(mg2b_dir), "mg2c": str(mg2c_dir),
        },
        "source_manifests": {
            "mg1": _artifact(mg1_dir / "graph_manifest.json"),
            "mg2a": _artifact(mg2a_dir / "operation_manifest.json"),
            "mg2b": _artifact(mg2b_dir / "dataflow_manifest.json"),
            "mg2c": _artifact(mg2c_dir / "policy_manifest.json"),
        },
        "output_artifacts": {name: _artifact(output_dir / name) for name in output_names},
        "artifact_counts": {
            "selected_cases": report["selected_case_count"],
            "operations": report["operation_count"], "flows": report["flow_count"],
            "policy_assessments": report["assessment_count"],
            "delta_nodes": report["delta_node_count"], "delta_edges": report["delta_edge_count"],
        },
        "storage_bytes": {
            "mg1_base_directory": _stage_size(mg1_dir),
            "mg2a_directory": _stage_size(mg2a_dir),
            "mg2b_directory": _stage_size(mg2b_dir),
            "mg2c_directory": _stage_size(mg2c_dir),
            "integration_outputs_excluding_manifest": sum((output_dir / name).stat().st_size for name in output_names),
        },
        "runtime_seconds": round(time.perf_counter() - started, 6),
        "environment": {
            "python": platform.python_version(), "platform": platform.platform(), "pyarrow": pa.__version__,
        },
        "policy_binding": contract["policy_binding"],
        "validation_status": report["status"],
        "contains_runtime_behavior": False,
        "contains_malicious_labels": False,
        "contains_predicted_risk_edges": False,
        "base_graph_was_duplicated": False,
    }
    _write_json(output_dir / "mg2_integration_manifest.json", manifest)
    return {
        "output_dir": str(output_dir), "validation_status": report["status"],
        "selected_case_count": report["selected_case_count"],
        "operation_count": report["operation_count"], "flow_count": report["flow_count"],
        "assessment_count": report["assessment_count"],
        "mg3_interface_version": MG3_INPUT_INTERFACE_VERSION,
    }


def validate_mg2_integration(
    integration_dir: Path, *, mg1_dir: Path | None = None, mg2a_dir: Path | None = None,
    mg2b_dir: Path | None = None, mg2c_dir: Path | None = None,
    policy_file: Path | None = None,
) -> dict[str, Any]:
    integration_dir = integration_dir.expanduser().resolve()
    manifest = _load_json(integration_dir / "mg2_integration_manifest.json")
    if manifest.get("schema_version") != MG2_INTEGRATION_SCHEMA_VERSION:
        raise ValueError("Unsupported MG2 integration schema version")
    inputs = manifest.get("input_directories", {})
    resolved = {
        "mg1": (mg1_dir or Path(inputs["mg1"])).expanduser().resolve(),
        "mg2a": (mg2a_dir or Path(inputs["mg2a"])).expanduser().resolve(),
        "mg2b": (mg2b_dir or Path(inputs["mg2b"])).expanduser().resolve(),
        "mg2c": (mg2c_dir or Path(inputs["mg2c"])).expanduser().resolve(),
    }
    manifest_names = {"mg1": "graph_manifest.json", "mg2a": "operation_manifest.json", "mg2b": "dataflow_manifest.json", "mg2c": "policy_manifest.json"}
    for stage, name in manifest_names.items():
        expected = manifest.get("source_manifests", {}).get(stage, {})
        path = resolved[stage] / name
        if sha256_file(path) != expected.get("sha256") or path.stat().st_size != expected.get("size_bytes"):
            raise ValueError(f"Integration source manifest mismatch: {stage}")
    expected_outputs = {
        "mg2_coverage_summary.csv", "mg3_input_contract.json", "mg2_integration_validation.json"
    }
    if set(manifest.get("output_artifacts", {})) != expected_outputs:
        raise ValueError("Integration manifest output_artifacts are incomplete")
    for name, metadata in manifest["output_artifacts"].items():
        path = integration_dir / name
        if sha256_file(path) != metadata.get("sha256") or path.stat().st_size != metadata.get("size_bytes"):
            raise ValueError(f"Integration output artifact mismatch: {name}")
    policy = load_policy(policy_file) if policy_file is not None else None
    report = validate_mg2_sources(
        mg1_dir=resolved["mg1"], mg2a_dir=resolved["mg2a"],
        mg2b_dir=resolved["mg2b"], mg2c_dir=resolved["mg2c"], policy=policy,
    )
    coverage = report.pop("coverage_rows")
    with (integration_dir / "mg2_coverage_summary.csv").open(encoding="utf-8", newline="") as handle:
        stored_coverage = list(csv.DictReader(handle))
    normalized = [{key: str(value) for key, value in row.items()} for row in coverage]
    if stored_coverage != normalized:
        raise ValueError("Stored MG2 coverage summary differs from validated sources")
    if _load_json(integration_dir / "mg2_integration_validation.json") != report:
        raise ValueError("Stored integration validation differs from validated sources")
    contract = _load_json(integration_dir / "mg3_input_contract.json")
    if contract.get("interface_version") != MG3_INPUT_INTERFACE_VERSION:
        raise ValueError("Unsupported MG3 input interface version")
    expected_contract = _mg3_contract(
        resolved["mg1"], resolved["mg2a"], resolved["mg2b"], resolved["mg2c"],
        report, policy,
    )
    if contract != expected_contract:
        raise ValueError("Stored MG3 input contract differs from validated sources")
    if manifest.get("base_graph_was_duplicated") is not False:
        raise ValueError("Integration manifest must declare compact base-graph referencing")
    if any(
        manifest.get(name) is not False
        for name in ("contains_runtime_behavior", "contains_malicious_labels", "contains_predicted_risk_edges")
    ):
        raise ValueError("Integration manifest contains unsupported behavioral or label claims")
    return report
