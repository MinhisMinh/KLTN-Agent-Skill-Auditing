"""Validated, case-scoped retrieval from MG2 multilingual integration v2."""
from __future__ import annotations

from collections import defaultdict
import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

import pyarrow as pa
import pyarrow.parquet as pq

from auditor.graph.mg2_integration_multilang_contracts import (
    MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION,
    MG3_MULTILANG_INPUT_INTERFACE_VERSION,
    UNIFIED_EVIDENCE_SCHEMA,
    UNIFIED_FLOW_SCHEMA,
    UNIFIED_OPERATION_SCHEMA,
    UNIFIED_POLICY_SCHEMA,
)
from auditor.graph.p1_adapter import sha256_file

from .contracts import EVIDENCE_SCHEMA


class MG2ContractError(ValueError):
    pass


def _json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise MG2ContractError(f"invalid JSON artifact: {path.name}") from exc
    if not isinstance(value, dict):
        raise MG2ContractError(f"{path.name} must contain an object")
    return value


def verify_mg2_integration(integration_dir: Path, *, require_upstream: bool = True, fixture_mode: bool = False) -> dict[str, Any]:
    root = integration_dir.expanduser().resolve()
    required = [
        "integration_manifest.json", "integration_validation.json", "mg3_multilang_input_contract.json",
        "unified_operations.parquet", "unified_flows.parquet", "unified_flow_evidence.parquet",
        "unified_policy_annotations.parquet",
    ]
    missing = [name for name in required if not (root / name).is_file()]
    if missing:
        raise MG2ContractError("missing MG2 integration artifacts: " + ", ".join(missing))
    manifest = _json(root / "integration_manifest.json")
    contract = _json(root / "mg3_multilang_input_contract.json")
    stored = _json(root / "integration_validation.json")
    if manifest.get("schema_version") != MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION:
        raise MG2ContractError("unsupported MG2 integration schema")
    if contract.get("interface_version") != MG3_MULTILANG_INPUT_INTERFACE_VERSION:
        raise MG2ContractError("unsupported MG3 multilingual interface")
    if stored.get("status") != "valid":
        raise MG2ContractError("stored MG2 integration validation is not valid")
    schemas = {
        "unified_operations.parquet": UNIFIED_OPERATION_SCHEMA,
        "unified_flows.parquet": UNIFIED_FLOW_SCHEMA,
        "unified_flow_evidence.parquet": UNIFIED_EVIDENCE_SCHEMA,
        "unified_policy_annotations.parquet": UNIFIED_POLICY_SCHEMA,
    }
    for name, expected in schemas.items():
        observed = pq.ParquetFile(root / name).schema_arrow
        if not observed.equals(expected, check_metadata=False):
            raise MG2ContractError(f"MG2 schema mismatch: {name}")
        metadata = manifest.get("output_artifacts", {}).get(name)
        if not isinstance(metadata, dict) or metadata.get("sha256") != sha256_file(root / name) or metadata.get("size_bytes") != (root / name).stat().st_size:
            raise MG2ContractError(f"MG2 output hash mismatch: {name}")
    upstream_missing: list[str] = []
    upstream_invalid: list[str] = []
    for group in ("input_manifests", "input_tables"):
        entries = manifest.get(group, {})
        if not entries and not fixture_mode:
            upstream_invalid.append(f"{group}:empty")
        for name, metadata in entries.items():
            path = Path(str(metadata.get("path", ""))).expanduser().resolve()
            if not path.is_file():
                upstream_missing.append(f"{group}.{name}")
            elif sha256_file(path) != metadata.get("sha256") or path.stat().st_size != metadata.get("size_bytes"):
                upstream_invalid.append(f"{group}.{name}")
    if upstream_invalid:
        raise MG2ContractError("MG2 upstream provenance mismatch: " + ", ".join(upstream_invalid))
    if require_upstream and upstream_missing:
        raise MG2ContractError("MG2 upstream artifacts are missing: " + ", ".join(upstream_missing))
    return {
        "status": "valid" if not upstream_missing else "validated_outputs_upstream_unavailable",
        "schema_version": manifest["schema_version"],
        "interface_version": contract["interface_version"],
        "integration_manifest_sha256": sha256_file(root / "integration_manifest.json"),
        "mg3_contract_sha256": sha256_file(root / "mg3_multilang_input_contract.json"),
        "upstream_missing": upstream_missing,
        "fixture_mode": fixture_mode,
    }


def _selected(path: Path, case_ids: set[str]) -> list[dict[str, Any]]:
    if not case_ids:
        return []
    return pq.read_table(path, filters=[("case_id", "in", sorted(case_ids))]).to_pylist()


def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return sorted({str(item) for item in value if item is not None})
    if isinstance(value, str) and value:
        try:
            decoded = json.loads(value)
            if isinstance(decoded, list):
                return sorted({str(item) for item in decoded})
        except json.JSONDecodeError:
            pass
        return [value]
    return []


def _evidence_id(kind: str, source_id: str) -> str:
    return "semev_" + hashlib.sha256(f"{kind}\x1f{source_id}".encode()).hexdigest()[:24]


def retrieve_case_evidence(integration_dir: Path, case_ids: Iterable[str], *, require_upstream: bool = True, fixture_mode: bool = False) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, dict[str, int]]]:
    root = integration_dir.expanduser().resolve()
    provenance = verify_mg2_integration(root, require_upstream=require_upstream, fixture_mode=fixture_mode)
    selected = set(case_ids)
    operations = _selected(root / "unified_operations.parquet", selected)
    flows = _selected(root / "unified_flows.parquet", selected)
    evidence = _selected(root / "unified_flow_evidence.parquet", selected)
    policies = _selected(root / "unified_policy_annotations.parquet", selected)
    operation_by_id = {row["operation_id"]: row for row in operations}
    if len(operation_by_id) != len(operations):
        raise MG2ContractError("duplicate operation IDs in selected MG2 evidence")
    flow_by_id = {row["flow_id"]: row for row in flows}
    if len(flow_by_id) != len(flows):
        raise MG2ContractError("duplicate flow IDs in selected MG2 evidence")
    evidence_by_flow: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen_evidence: set[str] = set()
    for row in evidence:
        if row["evidence_id"] in seen_evidence or row["flow_id"] not in flow_by_id:
            raise MG2ContractError("duplicate or orphan flow evidence")
        if row["case_id"] != flow_by_id[row["flow_id"]]["case_id"]:
            raise MG2ContractError("cross-case flow evidence")
        seen_evidence.add(row["evidence_id"]); evidence_by_flow[row["flow_id"]].append(row)
    for flow in flows:
        source = operation_by_id.get(flow["source_operation_id"]); sink = operation_by_id.get(flow["sink_operation_id"])
        if source is None or sink is None:
            raise MG2ContractError("flow has a missing operation endpoint")
        if source["case_id"] != flow["case_id"] or sink["case_id"] != flow["case_id"]:
            raise MG2ContractError("cross-case flow endpoint")
        expected = json.loads(flow["ordered_evidence_ids"])
        actual_rows = sorted(evidence_by_flow.get(flow["flow_id"], []), key=lambda item: item["step_index"])
        if expected != [item["evidence_id"] for item in actual_rows]:
            raise MG2ContractError("flow evidence ordering or reference mismatch")
    rows: list[dict[str, Any]] = []
    for operation in operations:
        rows.append({
            "evidence_candidate_id": _evidence_id("OPERATION", operation["operation_id"]),
            "case_id": operation["case_id"], "evidence_kind": "OPERATION",
            "operation_id": operation["operation_id"], "flow_id": None, "evidence_id": None,
            "relative_path": operation["relative_path"], "language_id": operation["language_id"],
            "operation_type": operation["operation_type"], "argument_summary": operation["argument_summary"],
            "analysis_status": operation["analysis_status"], "resolution_status": operation["resolution_status"],
            "line_start": operation["line_start"], "line_end": operation["line_end"],
            "evidence_ref": operation["evidence_ref"], "uncertainty_flags": _as_list(operation["uncertainty_flags"]),
            "source_artifact": operation["origin_artifact"],
        })
    for flow in flows:
        rows.append({
            "evidence_candidate_id": _evidence_id("FLOW", flow["flow_id"]),
            "case_id": flow["case_id"], "evidence_kind": "FLOW", "operation_id": None,
            "flow_id": flow["flow_id"], "evidence_id": None, "relative_path": flow["relative_path"],
            "language_id": flow["language_id"], "operation_type": f"{flow['source_operation_type']}->{flow['sink_operation_type']}",
            "argument_summary": None, "analysis_status": flow["flow_analysis_status"], "resolution_status": None,
            "line_start": None, "line_end": None, "evidence_ref": None,
            "uncertainty_flags": _as_list(flow["limitations"]), "source_artifact": flow["origin_artifact"],
        })
    for item in evidence:
        rows.append({
            "evidence_candidate_id": _evidence_id("FLOW_EVIDENCE", item["evidence_id"]),
            "case_id": item["case_id"], "evidence_kind": "FLOW_EVIDENCE", "operation_id": None,
            "flow_id": item["flow_id"], "evidence_id": item["evidence_id"], "relative_path": item["relative_path"],
            "language_id": item["language_id"], "operation_type": item["step_kind"], "argument_summary": item["symbol"],
            "analysis_status": "UNCERTAIN" if item["uncertain"] else "SUPPORTED_STEP", "resolution_status": None,
            "line_start": item["line_start"], "line_end": item["line_end"], "evidence_ref": item["evidence_ref"],
            "uncertainty_flags": ["uncertain_step"] if item["uncertain"] else [], "source_artifact": item["origin_artifact"],
        })
    coverage: dict[str, dict[str, int]] = {}
    policy_by_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for policy in policies: policy_by_case[policy["case_id"]].append(policy)
    for case_id in selected:
        case_policies = policy_by_case.get(case_id, [])
        evaluated = sum(row.get("policy_coverage_status") == "EVALUATED" for row in case_policies)
        coverage[case_id] = {
            "operation_count": sum(row["case_id"] == case_id for row in operations),
            "flow_count": sum(row["case_id"] == case_id for row in flows),
            "flow_evidence_count": sum(row["case_id"] == case_id for row in evidence),
            "policy_coverage_status": "EVALUATED" if evaluated else "UNAVAILABLE_OR_UNEVALUATED",
        }
    return sorted(rows, key=lambda row: (row["case_id"], row["evidence_kind"], row["evidence_candidate_id"])), provenance, coverage
