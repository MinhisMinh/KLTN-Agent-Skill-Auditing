"""Build MG2C trusted-policy assessments as compact graph deltas."""
from __future__ import annotations

import csv
import json
import platform
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .builder import _check_output_path
from .contracts import EDGE_SCHEMA, NODE_SCHEMA, EdgeType, NodeType, ProvenanceLevel, versioned_attributes, versioned_stable_id
from .mg2_contracts import OPERATION_SCHEMA
from .mg2_policy import TrustedPolicy, assess_operation, load_policy
from .mg2c_contracts import ASSESSMENT_SCHEMA, MG2C_SCHEMA_VERSION, MG2C_TOOL_VERSION, POLICY_COVERAGE_COLUMNS
from .mg2c_validation import validate_assessment_rows
from .p1_adapter import sha256_file


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict): raise ValueError(f"{path.name} is not a JSON object")
    return value


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _case_ids(mg2a_dir: Path) -> tuple[str, ...]:
    with (mg2a_dir / "operation_coverage.csv").open(encoding="utf-8", newline="") as handle: rows = list(csv.DictReader(handle))
    ids = [str(row["case_id"]) for row in rows]
    if len(ids) != len(set(ids)): raise ValueError("MG2A coverage has duplicate cases")
    return tuple(sorted(ids))


def _assessment_node(row: dict[str, Any]) -> dict[str, Any]:
    evidence_ref = f"mg2c:assessment:{row['assessment_id']}"
    return {
        "node_id": row["assessment_id"], "case_id": row["case_id"], "node_type": NodeType.POLICY_ASSESSMENT.value, "relative_path": None,
        "attributes_json": versioned_attributes(MG2C_SCHEMA_VERSION, operation_id=row["operation_id"], task_id=row["task_id"], policy_id=row["policy_id"], policy_version=row["policy_version"], assessment_state=row["assessment_state"], operation_type=row["operation_type"], normalized_target=row["normalized_target"], target_status=row["target_status"], decision_reason=row["decision_reason"], matched_rule_refs=json.loads(row["matched_rule_refs"]), limitations=json.loads(row["limitations"]), relationship_semantics="trusted_policy_static_assessment"),
        "evidence_ref": evidence_ref,
    }


def _assessment_edge(row: dict[str, Any]) -> dict[str, Any]:
    evidence_ref = f"mg2c:assessment:{row['assessment_id']}"
    return {
        "edge_id": versioned_stable_id(MG2C_SCHEMA_VERSION, "edge", case_id=row["case_id"], edge_type=EdgeType.POLICY_ASSESSES_OPERATION.value, source_node_id=row["assessment_id"], target_node_id=row["operation_id"]),
        "case_id": row["case_id"], "source_node_id": row["assessment_id"], "target_node_id": row["operation_id"], "edge_type": EdgeType.POLICY_ASSESSES_OPERATION.value,
        "evidence_ref": evidence_ref, "provenance_level": ProvenanceLevel.POLICY_ASSESSMENT.value,
        "attributes_json": versioned_attributes(MG2C_SCHEMA_VERSION, assessment_id=row["assessment_id"], assessment_state=row["assessment_state"], relationship_semantics="assessment_applies_to_operation"),
    }


def build_mg2c_assessments(*, mg2a_dir: Path, mg2b_dir: Path, output_dir: Path, policy_file: Path | None = None, protected_dataset_root: Path | None = None) -> dict[str, Any]:
    mg2a_dir, mg2b_dir = mg2a_dir.resolve(), mg2b_dir.resolve()
    protected = protected_dataset_root.resolve() if protected_dataset_root else (Path.cwd() / "Project" / "Dataset").resolve()
    output_dir = _check_output_path(output_dir, protected, mg2a_dir)
    if output_dir == mg2b_dir or mg2b_dir in output_dir.parents:
        raise ValueError(f"Refusing MG2C output inside immutable MG2B directory: {output_dir}")
    required = [mg2a_dir / name for name in ("operations.parquet", "operation_coverage.csv", "operation_manifest.json", "operation_validation.json")]
    required += [mg2b_dir / name for name in ("dataflow_candidates.parquet", "dataflow_manifest.json", "dataflow_validation.json")]
    missing = [str(path) for path in required if not path.is_file()]
    if missing: raise FileNotFoundError("Missing MG2C inputs: " + ", ".join(missing))
    mg2a_manifest = _load_json(mg2a_dir / "operation_manifest.json")
    mg2b_manifest = _load_json(mg2b_dir / "dataflow_manifest.json")
    if mg2a_manifest.get("schema_version") != "mg2a_operations_v1" or _load_json(mg2a_dir / "operation_validation.json").get("status") != "valid": raise ValueError("MG2C requires valid MG2A artifacts")
    if mg2b_manifest.get("schema_version") != "mg2b_dataflow_v1" or _load_json(mg2b_dir / "dataflow_validation.json").get("status") != "valid": raise ValueError("MG2C requires valid MG2B artifacts")
    operations_path = mg2a_dir / "operations.parquet"
    if pq.ParquetFile(operations_path).schema_arrow.names != OPERATION_SCHEMA.names: raise ValueError("MG2A operation schema mismatch")
    operation_hash = sha256_file(operations_path)
    if operation_hash != mg2a_manifest.get("output_artifacts", {}).get("operations.parquet", {}).get("sha256"): raise ValueError("MG2A operation hash mismatch")
    if operation_hash != mg2b_manifest.get("source_artifacts", {}).get("mg2a_operations", {}).get("sha256"): raise ValueError("MG2A/MG2B provenance mismatch")
    dataflow_path = mg2b_dir / "dataflow_candidates.parquet"
    if sha256_file(dataflow_path) != mg2b_manifest.get("output_artifacts", {}).get("dataflow_candidates.parquet", {}).get("sha256"): raise ValueError("MG2B dataflow hash mismatch")
    policy: TrustedPolicy | None = load_policy(policy_file) if policy_file is not None else None
    operations = pq.read_table(operations_path).to_pylist()
    case_ids = _case_ids(mg2a_dir)
    assessments = [assess_operation(row, policy) for row in operations]
    assessments.sort(key=lambda row: (row["case_id"], row["operation_id"], row["assessment_id"]))
    nodes = [_assessment_node(row) for row in assessments]
    edges = [_assessment_edge(row) for row in assessments]
    per_case: dict[str, Counter[str]] = defaultdict(Counter)
    for row in assessments:
        counter = per_case[str(row["case_id"])]
        counter["operation_count"] += 1
        counter["policy_available_operation_count"] += policy is not None
        counter[{"RESOLVED": "resolved_target_count", "UNRESOLVED": "unresolved_target_count", "NOT_REQUIRED": "not_required_target_count", "NOT_EVALUATED": "not_evaluated_target_count"}[str(row["target_status"])]] += 1
        counter[{"PERMITTED": "permitted_count", "PROHIBITED": "prohibited_count", "POTENTIALLY_PROHIBITED": "potentially_prohibited_count", "UNRESOLVED": "unresolved_count", "NOT_APPLICABLE": "not_applicable_count"}[str(row["assessment_state"])]] += 1
    coverage = [{name: case_id if name == "case_id" else per_case[case_id][name] for name in POLICY_COVERAGE_COLUMNS} for case_id in case_ids]
    validation = validate_assessment_rows(assessments, nodes, edges, operations, policy)
    if validation["status"] != "valid": raise ValueError("MG2C construction failed validation: " + "; ".join(validation["errors"]))
    output_dir.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(assessments, schema=ASSESSMENT_SCHEMA), output_dir / "policy_assessments.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(nodes, schema=NODE_SCHEMA), output_dir / "policy_assessment_nodes.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(edges, schema=EDGE_SCHEMA), output_dir / "policy_assessment_edges.parquet", compression="zstd")
    with (output_dir / "policy_coverage.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(POLICY_COVERAGE_COLUMNS)); writer.writeheader(); writer.writerows(coverage)
    output_artifacts = {name: {"sha256": sha256_file(output_dir / name), "size_bytes": (output_dir / name).stat().st_size} for name in ("policy_assessments.parquet", "policy_assessment_nodes.parquet", "policy_assessment_edges.parquet", "policy_coverage.csv")}
    policy_binding = ({"status": "trusted_policy_loaded", "task_id": policy.task_id, "policy_id": policy.policy_id, "policy_version": policy.policy_version, "sha256": policy.sha256, "source_path": policy.source_path} if policy else {"status": "not_provided", "task_id": None, "policy_id": None, "policy_version": None, "sha256": None, "source_path": None})
    manifest = {
        "schema_version": MG2C_SCHEMA_VERSION, "tool": {"name": "kltn-auditor-mg2c", "version": MG2C_TOOL_VERSION}, "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {"mg2a_operations": str(mg2a_dir), "mg2b_dataflow": str(mg2b_dir)}, "policy_binding": policy_binding,
        "source_artifacts": {"mg2a_operations": {"sha256": operation_hash, "row_count": len(operations)}, "mg2a_manifest": {"sha256": sha256_file(mg2a_dir / "operation_manifest.json")}, "mg2b_dataflow_candidates": {"sha256": sha256_file(dataflow_path)}, "mg2b_manifest": {"sha256": sha256_file(mg2b_dir / "dataflow_manifest.json")}},
        "output_artifacts": output_artifacts, "run_options": {"selected_case_count": len(case_ids), "case_selection": "inherited_from_mg2a", "policy_mode": "trusted_explicit_file" if policy else "no_trusted_policy"},
        "environment": {"python": platform.python_version(), "platform": platform.platform(), "pyarrow": pa.__version__}, "artifact_counts": {"policy_assessments": len(assessments), "assessment_nodes": len(nodes), "assessment_edges": len(edges)},
        "validation_status": validation["status"], "errors": [], "contains_policy_conflict_candidates": any(row["assessment_state"] in {"PROHIBITED", "POTENTIALLY_PROHIBITED"} for row in assessments), "contains_runtime_behavior": False, "contains_malicious_labels": False, "contains_predicted_risk_edges": False, "policy_conflict_implies_malicious_intent": False,
    }
    _write_json(output_dir / "policy_manifest.json", manifest)
    _write_json(output_dir / "policy_validation.json", validation)
    return {"output_dir": str(output_dir), "selected_case_count": len(case_ids), "assessment_count": len(assessments), "assessment_state_counts": validation["assessment_state_counts"], "policy_binding_status": policy_binding["status"], "validation_status": validation["status"]}
