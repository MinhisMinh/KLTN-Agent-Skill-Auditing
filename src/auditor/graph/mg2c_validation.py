"""Validation for MG2C policy assessments and compact graph deltas."""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from .contracts import EDGE_SCHEMA, FORBIDDEN_FIELDS, NODE_SCHEMA, EdgeType, NodeType, ProvenanceLevel
from .mg2_contracts import OPERATION_SCHEMA
from .mg2_policy import TrustedPolicy, assess_operation
from .mg2c_contracts import ASSESSMENT_SCHEMA, MG2C_SCHEMA_VERSION, POLICY_COVERAGE_COLUMNS, AssessmentState, TargetStatus
from .p1_adapter import sha256_file


def _forbidden_count(value: Any) -> int:
    if isinstance(value, dict): return sum(int(str(key).casefold() in FORBIDDEN_FIELDS) + _forbidden_count(item) for key, item in value.items())
    if isinstance(value, list): return sum(_forbidden_count(item) for item in value)
    return 0


def _allowed_rule_refs(policy: TrustedPolicy | None) -> set[str]:
    if policy is None: return set()
    document = policy.document
    refs = {"default_action", "environment.secret_default_action", "dynamic_execution.allow"}
    for section, field in (("filesystem", "read_allow"), ("filesystem", "write_allow"), ("process", "allow_executables"), ("network", "allow_destinations"), ("environment", "allow_keys"), ("environment", "allow_secret_keys")):
        refs.update(f"{section}.{field}[{index}]" for index, _ in enumerate(document[section][field]))
    return refs


def validate_assessment_rows(assessments: list[dict[str, Any]], nodes: list[dict[str, Any]], edges: list[dict[str, Any]], operations: list[dict[str, Any]], policy: TrustedPolicy | None) -> dict[str, Any]:
    errors: list[str] = []
    operation_by_id = {str(row["operation_id"]): row for row in operations}
    assessment_ids = [str(row["assessment_id"]) for row in assessments]
    node_ids = [str(row["node_id"]) for row in nodes]
    edge_ids = [str(row["edge_id"]) for row in edges]
    duplicate_assessments = len(assessment_ids) - len(set(assessment_ids))
    duplicate_nodes = len(node_ids) - len(set(node_ids))
    duplicate_edges = len(edge_ids) - len(set(edge_ids))
    if duplicate_assessments: errors.append(f"duplicate assessment IDs: {duplicate_assessments}")
    if duplicate_nodes: errors.append(f"duplicate assessment node IDs: {duplicate_nodes}")
    if duplicate_edges: errors.append(f"duplicate assessment edge IDs: {duplicate_edges}")
    allowed_states = {item.value for item in AssessmentState}
    allowed_targets = {item.value for item in TargetStatus}
    allowed_rules = _allowed_rule_refs(policy)
    invalid_assessment_count = 0
    forbidden_count = 0
    assessment_by_id = {str(row["assessment_id"]): row for row in assessments}
    operation_ownership = Counter()
    for row in assessments:
        operation = operation_by_id.get(str(row["operation_id"]))
        if (
            operation is None or operation["case_id"] != row["case_id"] or operation["operation_type"] != row["operation_type"]
            or row["assessment_state"] not in allowed_states or row["target_status"] not in allowed_targets
            or row["schema_version"] != MG2C_SCHEMA_VERSION
        ): invalid_assessment_count += 1
        if policy is None:
            if any(row[field] is not None for field in ("task_id", "policy_id", "policy_version")) or row["assessment_state"] != AssessmentState.UNRESOLVED.value or row["decision_reason"] != "trusted_policy_not_provided": invalid_assessment_count += 1
        elif (row["task_id"], row["policy_id"], row["policy_version"]) != (policy.task_id, policy.policy_id, policy.policy_version): invalid_assessment_count += 1
        if operation is not None:
            expected = assess_operation(operation, policy)
            if any(row.get(field.name) != expected.get(field.name) for field in ASSESSMENT_SCHEMA):
                invalid_assessment_count += 1
        for field in ("matched_rule_refs", "evidence_refs", "limitations"):
            try: value = json.loads(str(row[field]))
            except (TypeError, ValueError, json.JSONDecodeError): invalid_assessment_count += 1; continue
            if not isinstance(value, list): invalid_assessment_count += 1; continue
            if field == "matched_rule_refs" and not set(value) <= allowed_rules: invalid_assessment_count += 1
            forbidden_count += _forbidden_count(value)
        operation_ownership[str(row["operation_id"])] += 1
    invalid_assessment_count += sum(operation_ownership[operation_id] != 1 for operation_id in operation_by_id)
    if invalid_assessment_count: errors.append(f"invalid policy assessments: {invalid_assessment_count}")

    node_by_id = {str(row["node_id"]): row for row in nodes}
    invalid_node_count = 0
    for node in nodes:
        assessment = assessment_by_id.get(str(node["node_id"]))
        if assessment is None or node["node_type"] != NodeType.POLICY_ASSESSMENT.value or node["case_id"] != assessment["case_id"] or node["evidence_ref"] != f"mg2c:assessment:{assessment['assessment_id']}": invalid_node_count += 1
        try: attributes = json.loads(str(node["attributes_json"]))
        except (TypeError, ValueError, json.JSONDecodeError): invalid_node_count += 1; continue
        forbidden_count += _forbidden_count(attributes)
        if assessment is not None and (
            attributes.get("assessment_state") != assessment["assessment_state"]
            or attributes.get("operation_id") != assessment["operation_id"]
        ): invalid_node_count += 1
    if invalid_node_count: errors.append(f"invalid policy assessment nodes: {invalid_node_count}")

    ownership = Counter()
    invalid_edge_count = 0
    cross_case_count = 0
    for edge in edges:
        assessment = assessment_by_id.get(str(edge["source_node_id"]))
        operation = operation_by_id.get(str(edge["target_node_id"]))
        if assessment is not None and operation is not None and not (assessment["case_id"] == operation["case_id"] == edge["case_id"]): cross_case_count += 1
        if (
            assessment is None or operation is None or edge["edge_type"] != EdgeType.POLICY_ASSESSES_OPERATION.value
            or edge["provenance_level"] != ProvenanceLevel.POLICY_ASSESSMENT.value
            or edge["case_id"] != assessment["case_id"] or operation["case_id"] != assessment["case_id"]
            or assessment["operation_id"] != operation["operation_id"]
            or edge["evidence_ref"] != f"mg2c:assessment:{assessment['assessment_id']}"
        ): invalid_edge_count += 1
        ownership[str(edge["source_node_id"])] += 1
        try: attributes = json.loads(str(edge["attributes_json"]))
        except (TypeError, ValueError, json.JSONDecodeError): invalid_edge_count += 1; continue
        forbidden_count += _forbidden_count(attributes)
        if assessment is not None and (
            attributes.get("assessment_id") != assessment["assessment_id"]
            or attributes.get("assessment_state") != assessment["assessment_state"]
        ): invalid_edge_count += 1
    invalid_edge_count += sum(ownership[assessment_id] != 1 for assessment_id in assessment_by_id)
    if invalid_edge_count: errors.append(f"invalid policy assessment edges: {invalid_edge_count}")
    if cross_case_count: errors.append(f"cross-case policy edges: {cross_case_count}")
    if len(assessments) != len(nodes) or len(assessments) != len(edges): errors.append("assessment/node/edge counts disagree")
    if forbidden_count: errors.append(f"prohibited metadata fields: {forbidden_count}")
    return {
        "schema_version": MG2C_SCHEMA_VERSION, "status": "valid" if not errors else "invalid",
        "assessment_count": len(assessments), "assessment_state_counts": dict(sorted(Counter(str(row["assessment_state"]) for row in assessments).items())),
        "target_status_counts": dict(sorted(Counter(str(row["target_status"]) for row in assessments).items())),
        "delta_node_count": len(nodes), "delta_edge_count": len(edges),
        "duplicate_assessment_id_count": duplicate_assessments, "duplicate_node_id_count": duplicate_nodes, "duplicate_edge_id_count": duplicate_edges,
        "invalid_assessment_count": invalid_assessment_count, "invalid_node_count": invalid_node_count, "invalid_edge_count": invalid_edge_count,
        "cross_case_edge_count": cross_case_count, "forbidden_field_occurrence_count": forbidden_count, "errors": errors,
    }


def validate_mg2c_directory(output_dir: Path, mg2a_dir: Path | None = None, policy: TrustedPolicy | None = None) -> dict[str, Any]:
    output_dir = output_dir.expanduser().resolve()
    required = {name: output_dir / name for name in ("policy_assessments.parquet", "policy_assessment_nodes.parquet", "policy_assessment_edges.parquet", "policy_coverage.csv", "policy_manifest.json", "policy_validation.json")}
    missing = [str(path) for path in required.values() if not path.is_file()]
    if missing: raise FileNotFoundError("Missing MG2C artifacts: " + ", ".join(missing))
    if pq.ParquetFile(required["policy_assessments.parquet"]).schema_arrow.names != ASSESSMENT_SCHEMA.names: raise ValueError("policy assessment schema mismatch")
    if pq.ParquetFile(required["policy_assessment_nodes.parquet"]).schema_arrow.names != NODE_SCHEMA.names or pq.ParquetFile(required["policy_assessment_edges.parquet"]).schema_arrow.names != EDGE_SCHEMA.names: raise ValueError("policy graph delta schema mismatch")
    manifest = json.loads(required["policy_manifest.json"].read_text(encoding="utf-8"))
    if manifest.get("schema_version") != MG2C_SCHEMA_VERSION: raise ValueError("Unsupported MG2C schema version")
    resolved_mg2a = (mg2a_dir or Path(manifest["input_directories"]["mg2a_operations"])).expanduser().resolve()
    operations_path = resolved_mg2a / "operations.parquet"
    if pq.ParquetFile(operations_path).schema_arrow.names != OPERATION_SCHEMA.names: raise ValueError("MG2A operations schema mismatch")
    if sha256_file(operations_path) != manifest["source_artifacts"]["mg2a_operations"]["sha256"]: raise ValueError("MG2A operations hash mismatch")
    expected_outputs = {"policy_assessments.parquet", "policy_assessment_nodes.parquet", "policy_assessment_edges.parquet", "policy_coverage.csv"}
    outputs = manifest.get("output_artifacts", {})
    if set(outputs) != expected_outputs: raise ValueError("MG2C output hashes are incomplete")
    for name, metadata in outputs.items():
        path = output_dir / name
        if sha256_file(path) != metadata.get("sha256") or path.stat().st_size != metadata.get("size_bytes"): raise ValueError(f"MG2C artifact hash/size mismatch: {name}")
    policy_status = manifest.get("policy_binding", {}).get("status")
    if policy_status == "trusted_policy_loaded":
        if policy is None: raise ValueError("Validation requires the trusted policy used by this MG2C run")
        if policy.sha256 != manifest["policy_binding"].get("sha256"): raise ValueError("Trusted policy hash mismatch")
    elif policy_status == "not_provided":
        if policy is not None: raise ValueError("This MG2C run did not use a policy")
    else: raise ValueError("Unknown MG2C policy binding status")
    assessments = pq.read_table(required["policy_assessments.parquet"]).to_pylist()
    nodes = pq.read_table(required["policy_assessment_nodes.parquet"]).to_pylist()
    edges = pq.read_table(required["policy_assessment_edges.parquet"]).to_pylist()
    operations = pq.read_table(operations_path).to_pylist()
    report = validate_assessment_rows(assessments, nodes, edges, operations, policy)
    with required["policy_coverage.csv"].open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != list(POLICY_COVERAGE_COLUMNS): report["errors"].append("policy coverage schema mismatch")
        coverage = list(reader)
    if len(coverage) != manifest.get("run_options", {}).get("selected_case_count"): report["errors"].append("policy coverage row count mismatch")
    if manifest.get("contains_runtime_behavior") is not False or manifest.get("contains_malicious_labels") is not False or manifest.get("contains_predicted_risk_edges") is not False: report["errors"].append("MG2C manifest interpretation declarations invalid")
    manifest_forbidden = _forbidden_count(manifest)
    if manifest_forbidden: report["forbidden_field_occurrence_count"] += manifest_forbidden; report["errors"].append(f"prohibited metadata fields in manifest: {manifest_forbidden}")
    if json.loads(required["policy_validation.json"].read_text(encoding="utf-8")).get("status") != "valid": report["errors"].append("stored policy validation is not valid")
    report["status"] = "valid" if not report["errors"] else "invalid"
    if report["errors"]: raise ValueError("MG2C validation failed: " + "; ".join(report["errors"]))
    return report
