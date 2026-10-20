"""Validation for MG3 candidate and normalized evidence artifacts."""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from .contracts import FORBIDDEN_FIELDS, versioned_stable_id
from .mg2_contracts import OPERATION_SCHEMA
from .mg2_integration import MG3_INPUT_INTERFACE_VERSION, validate_mg2_integration
from .mg2b_contracts import DATAFLOW_SCHEMA
from .mg2c_contracts import ASSESSMENT_SCHEMA
from .mg3_candidates import _flow_candidate_type, build_candidate_coverage, generate_candidates
from .mg3_contracts import (
    CANDIDATE_COVERAGE_COLUMNS,
    CANDIDATE_EVIDENCE_SCHEMA,
    CANDIDATE_SCHEMA,
    CandidateAnalysisStatus,
    CandidateProvenance,
    CandidateStatus,
    CandidateType,
    EvidenceKind,
    EvidenceStrength,
    FLOW_SINK_OPERATION_TYPES,
    FLOW_SOURCE_OPERATION_TYPES,
    HIGH_IMPACT_OPERATION_TYPES,
    MG3_SCHEMA_VERSION,
)
from .p1_adapter import sha256_file


MG3_PROHIBITED_FIELDS = FORBIDDEN_FIELDS | frozenset(
    {
        "malicious", "malicious_label", "ground_truth", "risk_edge_label",
        "probability", "confidence_score", "block_decision", "reviewer_notes",
    }
)


def _forbidden_count(value: Any) -> int:
    if isinstance(value, dict):
        return sum(
            int(str(key).casefold() in MG3_PROHIBITED_FIELDS) + _forbidden_count(item)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return sum(_forbidden_count(item) for item in value)
    return 0


def _json_list(value: Any, field: str) -> list[Any]:
    try:
        parsed = json.loads(str(value))
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ValueError(f"{field} is malformed JSON") from exc
    if not isinstance(parsed, list):
        raise ValueError(f"{field} is not a JSON list")
    return parsed


def validate_candidate_rows(
    candidates: list[dict[str, Any]],
    evidence_rows: list[dict[str, Any]],
    operations: list[dict[str, Any]],
    flows: list[dict[str, Any]],
    assessments: list[dict[str, Any]],
) -> dict[str, Any]:
    errors: list[str] = []
    operation_by_id = {str(row["operation_id"]): row for row in operations}
    flow_by_id = {str(row["flow_id"]): row for row in flows}
    assessment_by_id = {str(row["assessment_id"]): row for row in assessments}
    entity_cases: dict[str, str] = {}
    for operation in operations:
        entity_cases[str(operation["operation_id"])] = str(operation["case_id"])
        entity_cases[str(operation["ast_entity_id"])] = str(operation["case_id"])
    for flow in flows:
        entity_cases[str(flow["flow_id"])] = str(flow["case_id"])
    for assessment in assessments:
        entity_cases[str(assessment["assessment_id"])] = str(assessment["case_id"])

    candidate_ids = [str(row["candidate_id"]) for row in candidates]
    evidence_ids = [str(row["evidence_id"]) for row in evidence_rows]
    duplicate_candidate_ids = len(candidate_ids) - len(set(candidate_ids))
    duplicate_evidence_ids = len(evidence_ids) - len(set(evidence_ids))
    semantic_keys = [
        (row["case_id"], row["candidate_type"], row["source_entity_id"], row["target_entity_id"])
        for row in candidates
    ]
    duplicate_semantic_count = len(semantic_keys) - len(set(semantic_keys))
    if duplicate_candidate_ids:
        errors.append(f"duplicate candidate IDs: {duplicate_candidate_ids}")
    if duplicate_evidence_ids:
        errors.append(f"duplicate evidence IDs: {duplicate_evidence_ids}")
    if duplicate_semantic_count:
        errors.append(f"semantically duplicate candidates: {duplicate_semantic_count}")

    allowed_types = {item.value for item in CandidateType}
    allowed_analysis = {item.value for item in CandidateAnalysisStatus}
    allowed_strength = {item.value for item in EvidenceStrength}
    allowed_provenance = {item.value for item in CandidateProvenance}
    allowed_evidence_kinds = {item.value for item in EvidenceKind}
    allowed_status = {item.value for item in CandidateStatus}
    evidence_by_candidate: dict[str, list[dict[str, Any]]] = defaultdict(list)
    invalid_evidence_count = 0
    cross_case_count = 0
    forbidden_count = 0

    for row in evidence_rows:
        evidence_by_candidate[str(row["candidate_id"])].append(row)
        expected_id = versioned_stable_id(
            MG3_SCHEMA_VERSION,
            "evidence",
            candidate_id=row["candidate_id"],
            evidence_kind=row["evidence_kind"],
            entity_id=row["entity_id"],
            evidence_ref=row["evidence_ref"],
        )
        entity_case = entity_cases.get(str(row["entity_id"]))
        if entity_case is not None and entity_case != row["case_id"]:
            cross_case_count += 1
        if (
            row["evidence_id"] != expected_id
            or row["evidence_kind"] not in allowed_evidence_kinds
            or row["provenance_level"] not in allowed_provenance
            or row["analysis_status"] not in allowed_analysis
            or row["schema_version"] != MG3_SCHEMA_VERSION
            or entity_case != row["case_id"]
            or not str(row["evidence_ref"]).strip()
            or (row["line_start"] is None) != (row["line_end"] is None)
            or (row["line_start"] is not None and (row["line_start"] < 1 or row["line_end"] < row["line_start"]))
        ):
            invalid_evidence_count += 1
        forbidden_count += _forbidden_count(row)

    invalid_candidate_count = 0
    candidate_type_counts: Counter[str] = Counter()
    analysis_status_counts: Counter[str] = Counter()
    for row in candidates:
        candidate_type_counts[str(row["candidate_type"])] += 1
        analysis_status_counts[str(row["analysis_status"])] += 1
        expected_id = versioned_stable_id(
            MG3_SCHEMA_VERSION,
            "candidate",
            case_id=row["case_id"],
            candidate_type=row["candidate_type"],
            source_entity_id=row["source_entity_id"],
            target_entity_id=row["target_entity_id"],
        )
        source_case = entity_cases.get(str(row["source_entity_id"]))
        target_case = entity_cases.get(str(row["target_entity_id"]))
        if source_case is not None and target_case is not None and not (
            source_case == target_case == row["case_id"]
        ):
            cross_case_count += 1
        malformed_json = False
        parsed: dict[str, list[Any]] = {}
        for field in ("supporting_evidence_ids", "source_spans", "sink_spans", "uncertainty_reasons", "policy_rule_refs"):
            try:
                parsed[field] = _json_list(row[field], field)
            except ValueError:
                malformed_json = True
                parsed[field] = []
        forbidden_count += _forbidden_count(parsed)
        owned_evidence = sorted(item["evidence_id"] for item in evidence_by_candidate.get(str(row["candidate_id"]), []))
        basic_invalid = (
            row["candidate_id"] != expected_id
            or row["candidate_type"] not in allowed_types
            or row["analysis_status"] not in allowed_analysis
            or row["evidence_strength"] not in allowed_strength
            or row["provenance_level"] not in allowed_provenance
            or row["candidate_status"] not in allowed_status
            or row["schema_version"] != MG3_SCHEMA_VERSION
            or source_case != row["case_id"] or target_case != row["case_id"]
            or malformed_json
            or sorted(str(value) for value in parsed["supporting_evidence_ids"]) != owned_evidence
            or not owned_evidence
        )
        candidate_type = str(row["candidate_type"])
        evidence_entity_ids = {
            str(item["entity_id"]) for item in evidence_by_candidate.get(str(row["candidate_id"]), [])
        }
        if candidate_type in {
            CandidateType.SOURCE_TO_SINK_CANDIDATE.value,
            CandidateType.SENSITIVE_READ_TO_NETWORK_CANDIDATE.value,
            CandidateType.INPUT_TO_PROCESS_EXEC_CANDIDATE.value,
            CandidateType.INPUT_TO_DYNAMIC_EXEC_CANDIDATE.value,
        }:
            matching_flows = [
                flow for flow in flows
                if flow["case_id"] == row["case_id"]
                and flow["source_operation_id"] == row["source_entity_id"]
                and flow["sink_operation_id"] == row["target_entity_id"]
                and flow["flow_status"] in {"STATICALLY_SUPPORTED", "POSSIBLE_BUT_UNRESOLVED"}
            ]
            source = operation_by_id.get(str(row["source_entity_id"]))
            sink = operation_by_id.get(str(row["target_entity_id"]))
            if (
                not matching_flows or source is None or sink is None
                or source["operation_type"] not in FLOW_SOURCE_OPERATION_TYPES
                or sink["operation_type"] not in FLOW_SINK_OPERATION_TYPES
                or _flow_candidate_type(source["operation_type"], sink["operation_type"]).value != candidate_type
                or not any(str(flow["flow_id"]) in evidence_entity_ids for flow in matching_flows)
            ):
                basic_invalid = True
        elif candidate_type == CandidateType.POLICY_CONFLICT_CANDIDATE.value:
            assessment = assessment_by_id.get(str(row["source_entity_id"]))
            expected_rules = [] if assessment is None else sorted(
                str(value) for value in _json_list(assessment["matched_rule_refs"], "matched_rule_refs")
            )
            if (
                assessment is None
                or assessment["operation_id"] != row["target_entity_id"]
                or assessment["assessment_state"] not in {"PROHIBITED", "POTENTIALLY_PROHIBITED"}
                or row["policy_assessment"] != assessment["assessment_state"]
                or sorted(str(value) for value in parsed["policy_rule_refs"]) != expected_rules
                or row["policy_rule_id"] != (expected_rules[0] if len(expected_rules) == 1 else None)
            ):
                basic_invalid = True
        elif candidate_type == CandidateType.UNRESOLVED_HIGH_IMPACT_OPERATION.value:
            operation = operation_by_id.get(str(row["target_entity_id"]))
            assessment = assessment_by_id.get(str(row["source_entity_id"]))
            valid_assessment_source = (
                assessment is not None
                and assessment["operation_id"] == row["target_entity_id"]
                and assessment["assessment_state"] == "UNRESOLVED"
            )
            valid_ast_source = (
                operation is not None
                and row["source_entity_id"] == operation["ast_entity_id"]
                and operation["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED"
            )
            if (
                operation is None
                or operation["operation_type"] not in HIGH_IMPACT_OPERATION_TYPES
                or not (valid_assessment_source or valid_ast_source)
            ):
                basic_invalid = True
        if basic_invalid:
            invalid_candidate_count += 1
        forbidden_count += _forbidden_count(row)

    orphan_evidence_count = sum(row["candidate_id"] not in set(candidate_ids) for row in evidence_rows)
    if invalid_candidate_count:
        errors.append(f"invalid candidates: {invalid_candidate_count}")
    if invalid_evidence_count:
        errors.append(f"invalid evidence rows: {invalid_evidence_count}")
    if orphan_evidence_count:
        errors.append(f"orphan evidence rows: {orphan_evidence_count}")
    if cross_case_count:
        errors.append(f"cross-case candidate/evidence references: {cross_case_count}")
    if forbidden_count:
        errors.append(f"prohibited metadata fields: {forbidden_count}")
    complete_span_count = 0
    for row in candidates:
        try:
            complete_span_count += bool(_json_list(row["source_spans"], "source_spans")) and bool(
                _json_list(row["sink_spans"], "sink_spans")
            )
        except ValueError:
            pass
    candidate_count = len(candidates)
    return {
        "schema_version": MG3_SCHEMA_VERSION,
        "status": "valid" if not errors else "invalid",
        "candidate_count": candidate_count,
        "candidate_type_counts": dict(sorted(candidate_type_counts.items())),
        "analysis_status_counts": dict(sorted(analysis_status_counts.items())),
        "evidence_row_count": len(evidence_rows),
        "complete_endpoint_candidate_count": candidate_count - sum(
            entity_cases.get(str(row["source_entity_id"])) != row["case_id"]
            or entity_cases.get(str(row["target_entity_id"])) != row["case_id"]
            for row in candidates
        ),
        "complete_span_candidate_count": complete_span_count,
        "requires_human_review_count": sum(
            row["candidate_status"] == CandidateStatus.UNREVIEWED.value for row in candidates
        ),
        "duplicate_candidate_id_count": duplicate_candidate_ids,
        "duplicate_evidence_id_count": duplicate_evidence_ids,
        "duplicate_semantic_candidate_count": duplicate_semantic_count,
        "invalid_candidate_count": invalid_candidate_count,
        "invalid_evidence_count": invalid_evidence_count,
        "orphan_evidence_count": orphan_evidence_count,
        "cross_case_reference_count": cross_case_count,
        "forbidden_field_occurrence_count": forbidden_count,
        "errors": errors,
    }


def _load_mg2_tables(contract: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    tables = contract["tables"]
    paths = {name: Path(tables[name]["path"]) for name in ("operations", "dataflow_candidates", "policy_assessments")}
    expected_schemas = {
        "operations": OPERATION_SCHEMA,
        "dataflow_candidates": DATAFLOW_SCHEMA,
        "policy_assessments": ASSESSMENT_SCHEMA,
    }
    for name, path in paths.items():
        if not path.is_file():
            raise FileNotFoundError(f"MG3 input table does not exist: {path}")
        if not pq.ParquetFile(path).schema_arrow.equals(expected_schemas[name]):
            raise ValueError(f"MG3 input table schema mismatch: {name}")
        if sha256_file(path) != tables[name]["sha256"]:
            raise ValueError(f"MG3 input table hash mismatch: {name}")
    return tuple(pq.read_table(paths[name]).to_pylist() for name in paths)  # type: ignore[return-value]


def validate_mg3_directory(
    output_dir: Path, mg2_integration_dir: Path | None = None,
    policy_file: Path | None = None,
) -> dict[str, Any]:
    output_dir = output_dir.expanduser().resolve()
    required_names = (
        "risk_edge_candidates.parquet", "candidate_evidence.parquet", "candidate_coverage.csv",
        "candidate_manifest.json", "candidate_validation.json",
    )
    missing = [str(output_dir / name) for name in required_names if not (output_dir / name).is_file()]
    if missing:
        raise FileNotFoundError("Missing MG3 artifacts: " + ", ".join(missing))
    manifest = json.loads((output_dir / "candidate_manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema_version") != MG3_SCHEMA_VERSION:
        raise ValueError("Unsupported MG3 schema version")
    integration_dir = (
        mg2_integration_dir or Path(manifest["input_directories"]["mg2_integration"])
    ).expanduser().resolve()
    validate_mg2_integration(integration_dir, policy_file=policy_file)
    contract_path = integration_dir / "mg3_input_contract.json"
    for name in ("mg2_integration_manifest.json", "mg2_integration_validation.json"):
        key = name.removesuffix(".json")
        if sha256_file(integration_dir / name) != manifest.get("source_artifacts", {}).get(key, {}).get("sha256"):
            raise ValueError(f"MG3 source artifact hash mismatch: {name}")
    if sha256_file(contract_path) != manifest.get("source_artifacts", {}).get("mg3_input_contract", {}).get("sha256"):
        raise ValueError("MG3 input contract hash mismatch")
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    if contract.get("interface_version") != MG3_INPUT_INTERFACE_VERSION:
        raise ValueError("Unsupported MG3 input interface")
    if manifest.get("policy_binding") != contract.get("policy_binding"):
        raise ValueError("MG3 policy binding differs from the input contract")
    operations, flows, assessments = _load_mg2_tables(contract)
    for name in ("operations", "dataflow_candidates", "policy_assessments"):
        if manifest.get("source_tables", {}).get(name) != {
            "sha256": contract["tables"][name]["sha256"],
            "row_count": contract["tables"][name]["row_count"],
        }:
            raise ValueError(f"MG3 source table declaration mismatch: {name}")
    selected_cases = set(manifest.get("run_options", {}).get("selected_case_ids", []))
    operations = [row for row in operations if row["case_id"] in selected_cases]
    flows = [row for row in flows if row["case_id"] in selected_cases]
    assessments = [row for row in assessments if row["case_id"] in selected_cases]

    candidate_path = output_dir / "risk_edge_candidates.parquet"
    evidence_path = output_dir / "candidate_evidence.parquet"
    if not pq.ParquetFile(candidate_path).schema_arrow.equals(CANDIDATE_SCHEMA):
        raise ValueError("risk_edge_candidates.parquet schema mismatch")
    if not pq.ParquetFile(evidence_path).schema_arrow.equals(CANDIDATE_EVIDENCE_SCHEMA):
        raise ValueError("candidate_evidence.parquet schema mismatch")
    expected_outputs = {"risk_edge_candidates.parquet", "candidate_evidence.parquet", "candidate_coverage.csv"}
    if set(manifest.get("output_artifacts", {})) != expected_outputs:
        raise ValueError("MG3 manifest output_artifacts are incomplete")
    for name, metadata in manifest["output_artifacts"].items():
        path = output_dir / name
        if sha256_file(path) != metadata.get("sha256") or path.stat().st_size != metadata.get("size_bytes"):
            raise ValueError(f"MG3 output artifact hash/size mismatch: {name}")

    candidates = pq.read_table(candidate_path).to_pylist()
    evidence = pq.read_table(evidence_path).to_pylist()
    report = validate_candidate_rows(candidates, evidence, operations, flows, assessments)
    expected_candidates, expected_evidence, expected_counters = generate_candidates(operations, flows, assessments)
    if candidates != expected_candidates:
        report["errors"].append("stored candidates differ from deterministic regeneration")
    if evidence != expected_evidence:
        report["errors"].append("stored evidence differs from deterministic regeneration")
    with (output_dir / "candidate_coverage.csv").open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        coverage = list(reader)
        if reader.fieldnames != list(CANDIDATE_COVERAGE_COLUMNS):
            report["errors"].append("candidate coverage schema mismatch")
    if {row["case_id"] for row in coverage} != selected_cases or len(coverage) != len(selected_cases):
        report["errors"].append("candidate coverage cases differ from selected cases")
    with (integration_dir / "mg2_coverage_summary.csv").open(encoding="utf-8", newline="") as handle:
        upstream_rows = list(csv.DictReader(handle))
    upstream = {str(row["case_id"]): row for row in upstream_rows}
    expected_coverage = build_candidate_coverage(tuple(sorted(selected_cases)), expected_counters, upstream)
    normalized_expected_coverage = [
        {key: str(value) for key, value in row.items()} for row in expected_coverage
    ]
    if coverage != normalized_expected_coverage:
        report["errors"].append("stored candidate coverage differs from deterministic regeneration")
    candidate_counts = Counter(str(row["case_id"]) for row in candidates)
    operation_counts = Counter(str(row["case_id"]) for row in operations)
    flow_counts = Counter(str(row["case_id"]) for row in flows)
    assessment_counts = Counter(str(row["case_id"]) for row in assessments)
    for row in coverage:
        case_id = str(row["case_id"])
        try:
            if (
                int(row["candidate_count"]) != candidate_counts[case_id]
                or int(row["operation_count"]) != operation_counts[case_id]
                or int(row["flow_count"]) != flow_counts[case_id]
                or int(row["policy_assessment_count"]) != assessment_counts[case_id]
                or int(row["requires_human_review_count"]) != candidate_counts[case_id]
            ):
                report["errors"].append(f"candidate coverage counts disagree for {case_id}")
        except (TypeError, ValueError):
            report["errors"].append(f"candidate coverage has non-integer counts for {case_id}")
    if manifest.get("contains_human_confirmed_labels") is not False:
        report["errors"].append("MG3 must not claim human-confirmed labels")
    if manifest.get("contains_ground_truth_risk_edges") is not False:
        report["errors"].append("MG3 must not claim ground-truth risk edges")
    if manifest.get("contains_runtime_behavior") is not False:
        report["errors"].append("MG3 must not claim runtime behavior")
    manifest_forbidden = _forbidden_count(manifest)
    if manifest_forbidden:
        report["forbidden_field_occurrence_count"] += manifest_forbidden
        report["errors"].append(f"prohibited metadata fields in manifest: {manifest_forbidden}")
    stored = json.loads((output_dir / "candidate_validation.json").read_text(encoding="utf-8"))
    if stored.get("status") != "valid":
        report["errors"].append("stored candidate validation is not valid")
    elif stored != report:
        report["errors"].append("stored candidate validation differs from regenerated validation")
    report["status"] = "valid" if not report["errors"] else "invalid"
    if report["errors"]:
        raise ValueError("MG3 validation failed: " + "; ".join(report["errors"]))
    return report
