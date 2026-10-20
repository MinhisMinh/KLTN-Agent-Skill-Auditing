"""Transparent MG3 candidate rules over validated MG2 evidence."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from typing import Any

from .contracts import canonical_json, versioned_stable_id
from .mg3_contracts import (
    CandidateAnalysisStatus,
    CandidateProvenance,
    CandidateStatus,
    CandidateType,
    CANDIDATE_COVERAGE_COLUMNS,
    EvidenceKind,
    EvidenceStrength,
    FLOW_SOURCE_OPERATION_TYPES,
    FLOW_SINK_OPERATION_TYPES,
    HIGH_IMPACT_OPERATION_TYPES,
    MG3_INFERENCE_VERSION,
    MG3_SCHEMA_VERSION,
    SUPPORTED_OPERATION_TYPES,
)


def build_candidate_coverage(
    selected_cases: tuple[str, ...], counters: dict[str, Counter[str]],
    upstream: dict[str, dict[str, str]],
) -> list[dict[str, Any]]:
    """Join deterministic MG3 counts with inherited MG2 limitation coverage."""
    type_fields = {
        "source_to_sink_candidate_count": CandidateType.SOURCE_TO_SINK_CANDIDATE.value,
        "sensitive_read_to_network_candidate_count": CandidateType.SENSITIVE_READ_TO_NETWORK_CANDIDATE.value,
        "input_to_process_exec_candidate_count": CandidateType.INPUT_TO_PROCESS_EXEC_CANDIDATE.value,
        "input_to_dynamic_exec_candidate_count": CandidateType.INPUT_TO_DYNAMIC_EXEC_CANDIDATE.value,
        "policy_conflict_candidate_count": CandidateType.POLICY_CONFLICT_CANDIDATE.value,
        "unresolved_high_impact_operation_count": CandidateType.UNRESOLVED_HIGH_IMPACT_OPERATION.value,
    }
    rows: list[dict[str, Any]] = []
    for case_id in selected_cases:
        counter = counters.get(case_id, Counter())
        source = upstream[case_id]
        row: dict[str, Any] = {
            "case_id": case_id,
            "operation_count": counter["operation_count"],
            "flow_count": counter["flow_count"],
            "policy_assessment_count": counter["policy_assessment_count"],
            "policy_unavailable_operation_count": counter["policy_unavailable_operation_count"],
            "unsupported_operation_type_count": counter["unsupported_operation_type_count"],
            "unsupported_flow_status_count": counter["unsupported_flow_status_count"],
            "missing_flow_endpoint_count": counter["missing_flow_endpoint_count"],
            "missing_assessment_operation_count": counter["missing_assessment_operation_count"],
            "upstream_unsupported_construct_count": int(source["unsupported_construct_count"]),
            "upstream_budget_exceeded_file_count": int(source["budget_exceeded_file_count"]),
            "upstream_not_observed_scope_count": int(source["not_observed_scope_count"]),
            "candidate_count": counter["candidate_count"],
            "supported_candidate_count": counter[f"analysis_status:{CandidateAnalysisStatus.SUPPORTED.value}"],
            "partial_candidate_count": counter[f"analysis_status:{CandidateAnalysisStatus.PARTIAL.value}"],
            "unresolved_candidate_count": counter[f"analysis_status:{CandidateAnalysisStatus.UNRESOLVED.value}"],
            "complete_endpoint_candidate_count": counter["complete_endpoint_candidate_count"],
            "complete_span_candidate_count": counter["complete_span_candidate_count"],
            "requires_human_review_count": counter["requires_human_review_count"],
        }
        row.update(
            {
                field: counter[f"candidate_type:{candidate_type}"]
                for field, candidate_type in type_fields.items()
            }
        )
        rows.append({name: row[name] for name in CANDIDATE_COVERAGE_COLUMNS})
    return rows


def _json_list(value: Any, field: str) -> list[Any]:
    if isinstance(value, list):
        return value
    try:
        parsed = json.loads(str(value))
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ValueError(f"{field} is not valid JSON") from exc
    if not isinstance(parsed, list):
        raise ValueError(f"{field} is not a JSON list")
    return parsed


def _span(operation: dict[str, Any]) -> dict[str, Any]:
    return {
        "relative_path": operation["relative_path"],
        "line_start": operation["line_start"],
        "line_end": operation["line_end"],
        "column_start": operation.get("column_start"),
        "column_end": operation.get("column_end"),
    }


def _operation_evidence(
    operation: dict[str, Any], kind: EvidenceKind, status: CandidateAnalysisStatus
) -> dict[str, Any]:
    return {
        "evidence_kind": kind.value,
        "entity_id": operation["operation_id"],
        "evidence_ref": operation["evidence_ref"],
        "relative_path": operation["relative_path"],
        "line_start": operation["line_start"],
        "line_end": operation["line_end"],
        "column_start": operation.get("column_start"),
        "column_end": operation.get("column_end"),
        "provenance_level": CandidateProvenance.STATIC_OPERATION_CANDIDATE.value,
        "analysis_status": status.value,
    }


def _flow_candidate_type(source_type: str, sink_type: str) -> CandidateType:
    if source_type in {"FILE_READ", "ENV_READ"} and sink_type == "NETWORK_SEND":
        return CandidateType.SENSITIVE_READ_TO_NETWORK_CANDIDATE
    if source_type in FLOW_SOURCE_OPERATION_TYPES and sink_type == "PROCESS_EXEC":
        return CandidateType.INPUT_TO_PROCESS_EXEC_CANDIDATE
    if source_type in FLOW_SOURCE_OPERATION_TYPES and sink_type == "DYNAMIC_EXEC":
        return CandidateType.INPUT_TO_DYNAMIC_EXEC_CANDIDATE
    return CandidateType.SOURCE_TO_SINK_CANDIDATE


def _new_draft(
    *, case_id: str, candidate_type: CandidateType, source_entity_id: str,
    target_entity_id: str, inference_method: str, provenance: CandidateProvenance,
    analysis_status: CandidateAnalysisStatus, strength: EvidenceStrength,
    source_spans: list[dict[str, Any]], sink_spans: list[dict[str, Any]],
    uncertainty: list[str], policy_assessment: str | None = None,
    policy_rule_refs: list[str] | None = None,
) -> dict[str, Any]:
    candidate_id = versioned_stable_id(
        MG3_SCHEMA_VERSION,
        "candidate",
        case_id=case_id,
        candidate_type=candidate_type.value,
        source_entity_id=source_entity_id,
        target_entity_id=target_entity_id,
    )
    return {
        "candidate_id": candidate_id,
        "case_id": case_id,
        "candidate_type": candidate_type.value,
        "source_entity_id": source_entity_id,
        "target_entity_id": target_entity_id,
        "inference_method": inference_method,
        "provenance_level": provenance.value,
        "analysis_status": analysis_status.value,
        "evidence_strength": strength.value,
        "source_spans": source_spans,
        "sink_spans": sink_spans,
        "uncertainty_reasons": set(uncertainty),
        "policy_assessment": policy_assessment,
        "policy_rule_refs": set(policy_rule_refs or []),
        "evidence": {},
    }


def _add_evidence(draft: dict[str, Any], evidence: dict[str, Any]) -> None:
    key = (
        evidence["evidence_kind"], evidence["entity_id"], evidence["evidence_ref"]
    )
    draft["evidence"][key] = evidence


def _merge_draft(existing: dict[str, Any], incoming: dict[str, Any]) -> None:
    existing["uncertainty_reasons"].update(incoming["uncertainty_reasons"])
    existing["policy_rule_refs"].update(incoming["policy_rule_refs"])
    existing["evidence"].update(incoming["evidence"])
    for field in ("source_spans", "sink_spans"):
        unique = {canonical_json(value): value for value in existing[field] + incoming[field]}
        existing[field] = [unique[key] for key in sorted(unique)]


def _finalize(drafts: dict[str, dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    candidates: list[dict[str, Any]] = []
    evidence_rows: list[dict[str, Any]] = []
    for candidate_id in sorted(drafts):
        draft = drafts[candidate_id]
        candidate_evidence: list[dict[str, Any]] = []
        for key in sorted(draft["evidence"]):
            evidence = draft["evidence"][key]
            evidence_id = versioned_stable_id(
                MG3_SCHEMA_VERSION,
                "evidence",
                candidate_id=candidate_id,
                evidence_kind=evidence["evidence_kind"],
                entity_id=evidence["entity_id"],
                evidence_ref=evidence["evidence_ref"],
            )
            candidate_evidence.append(
                {
                    "evidence_id": evidence_id,
                    "candidate_id": candidate_id,
                    "case_id": draft["case_id"],
                    **evidence,
                    "schema_version": MG3_SCHEMA_VERSION,
                }
            )
        candidate_evidence.sort(key=lambda row: row["evidence_id"])
        evidence_rows.extend(candidate_evidence)
        rule_refs = sorted(draft["policy_rule_refs"])
        candidates.append(
            {
                "candidate_id": candidate_id,
                "case_id": draft["case_id"],
                "candidate_type": draft["candidate_type"],
                "source_entity_id": draft["source_entity_id"],
                "target_entity_id": draft["target_entity_id"],
                "supporting_evidence_ids": canonical_json(
                    [row["evidence_id"] for row in candidate_evidence]
                ),
                "source_spans": canonical_json(draft["source_spans"]),
                "sink_spans": canonical_json(draft["sink_spans"]),
                "inference_method": draft["inference_method"],
                "provenance_level": draft["provenance_level"],
                "analysis_status": draft["analysis_status"],
                "evidence_strength": draft["evidence_strength"],
                "uncertainty_reasons": canonical_json(sorted(draft["uncertainty_reasons"])),
                "policy_rule_id": rule_refs[0] if len(rule_refs) == 1 else None,
                "policy_rule_refs": canonical_json(rule_refs),
                "policy_assessment": draft["policy_assessment"],
                "candidate_status": CandidateStatus.UNREVIEWED.value,
                "schema_version": MG3_SCHEMA_VERSION,
            }
        )
    candidates.sort(
        key=lambda row: (
            row["case_id"], row["candidate_type"], row["source_entity_id"],
            row["target_entity_id"], row["candidate_id"],
        )
    )
    evidence_rows.sort(key=lambda row: (row["case_id"], row["candidate_id"], row["evidence_id"]))
    return candidates, evidence_rows


def generate_candidates(
    operations: list[dict[str, Any]],
    flows: list[dict[str, Any]],
    assessments: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Counter[str]]]:
    """Generate review candidates only from explicit MG2 evidence."""
    operations_by_id = {str(row["operation_id"]): row for row in operations}
    assessments_by_operation = {
        str(row["operation_id"]): row for row in assessments
    }
    counters: dict[str, Counter[str]] = defaultdict(Counter)
    drafts: dict[str, dict[str, Any]] = {}

    for operation in operations:
        case_counter = counters[str(operation["case_id"])]
        case_counter["operation_count"] += 1
        if operation["operation_type"] not in SUPPORTED_OPERATION_TYPES:
            case_counter["unsupported_operation_type_count"] += 1
    for assessment in assessments:
        case_counter = counters[str(assessment["case_id"])]
        case_counter["policy_assessment_count"] += 1
        if assessment.get("task_id") is None:
            case_counter["policy_unavailable_operation_count"] += 1
        operation = operations_by_id.get(str(assessment["operation_id"]))
        if operation is None:
            case_counter["missing_assessment_operation_count"] += 1
            continue
        state = str(assessment["assessment_state"])
        if state in {"PROHIBITED", "POTENTIALLY_PROHIBITED"}:
            partial = state == "POTENTIALLY_PROHIBITED"
            limitations = [str(value) for value in _json_list(assessment["limitations"], "limitations")]
            rules = [str(value) for value in _json_list(assessment["matched_rule_refs"], "matched_rule_refs")]
            draft = _new_draft(
                case_id=str(operation["case_id"]),
                candidate_type=CandidateType.POLICY_CONFLICT_CANDIDATE,
                source_entity_id=str(assessment["assessment_id"]),
                target_entity_id=str(operation["operation_id"]),
                inference_method=f"{MG3_INFERENCE_VERSION}:policy_conflict",
                provenance=CandidateProvenance.POLICY_ASSESSMENT_CANDIDATE,
                analysis_status=CandidateAnalysisStatus.PARTIAL if partial else CandidateAnalysisStatus.SUPPORTED,
                strength=EvidenceStrength.PARTIAL_POLICY if partial else EvidenceStrength.POLICY_SUPPORTED,
                source_spans=[], sink_spans=[_span(operation)],
                uncertainty=limitations + (["policy_conflict_is_not_malicious_intent"]),
                policy_assessment=state, policy_rule_refs=rules,
            )
            _add_evidence(
                draft,
                {
                    "evidence_kind": EvidenceKind.POLICY_ASSESSMENT.value,
                    "entity_id": assessment["assessment_id"],
                    "evidence_ref": f"mg2c:assessment:{assessment['assessment_id']}",
                    "relative_path": None, "line_start": None, "line_end": None,
                    "column_start": None, "column_end": None,
                    "provenance_level": CandidateProvenance.POLICY_ASSESSMENT_CANDIDATE.value,
                    "analysis_status": draft["analysis_status"],
                },
            )
            _add_evidence(draft, _operation_evidence(operation, EvidenceKind.ASSESSED_OPERATION, CandidateAnalysisStatus.SUPPORTED))
            if draft["candidate_id"] in drafts:
                _merge_draft(drafts[draft["candidate_id"]], draft)
            else:
                drafts[draft["candidate_id"]] = draft

    for flow in flows:
        case_counter = counters[str(flow["case_id"])]
        case_counter["flow_count"] += 1
        if flow["flow_status"] not in {"STATICALLY_SUPPORTED", "POSSIBLE_BUT_UNRESOLVED"}:
            case_counter["unsupported_flow_status_count"] += 1
            continue
        source = operations_by_id.get(str(flow["source_operation_id"]))
        sink = operations_by_id.get(str(flow["sink_operation_id"]))
        if source is None or sink is None:
            case_counter["missing_flow_endpoint_count"] += 1
            continue
        candidate_type = _flow_candidate_type(str(source["operation_type"]), str(sink["operation_type"]))
        partial = flow["flow_status"] == "POSSIBLE_BUT_UNRESOLVED"
        limitations = [str(value) for value in _json_list(flow["limitations"], "limitations")]
        if candidate_type == CandidateType.SENSITIVE_READ_TO_NETWORK_CANDIDATE:
            limitations.append("source_sensitivity_not_established")
        draft = _new_draft(
            case_id=str(flow["case_id"]), candidate_type=candidate_type,
            source_entity_id=str(source["operation_id"]), target_entity_id=str(sink["operation_id"]),
            inference_method=f"{MG3_INFERENCE_VERSION}:static_dataflow_pattern",
            provenance=CandidateProvenance.STATIC_DATAFLOW_CANDIDATE,
            analysis_status=CandidateAnalysisStatus.PARTIAL if partial else CandidateAnalysisStatus.SUPPORTED,
            strength=EvidenceStrength.PARTIAL_STATIC if partial else EvidenceStrength.STATICALLY_SUPPORTED,
            source_spans=[_span(source)], sink_spans=[_span(sink)], uncertainty=limitations,
        )
        _add_evidence(draft, _operation_evidence(source, EvidenceKind.SOURCE_OPERATION, CandidateAnalysisStatus.SUPPORTED))
        _add_evidence(
            draft,
            {
                "evidence_kind": EvidenceKind.STATIC_DATAFLOW.value,
                "entity_id": flow["flow_id"], "evidence_ref": f"mg2b:flow:{flow['flow_id']}",
                "relative_path": source["relative_path"], "line_start": source["line_start"],
                "line_end": sink["line_end"], "column_start": None, "column_end": None,
                "provenance_level": CandidateProvenance.STATIC_DATAFLOW_CANDIDATE.value,
                "analysis_status": draft["analysis_status"],
            },
        )
        _add_evidence(draft, _operation_evidence(sink, EvidenceKind.SINK_OPERATION, CandidateAnalysisStatus.SUPPORTED))
        if draft["candidate_id"] in drafts:
            _merge_draft(drafts[draft["candidate_id"]], draft)
        else:
            drafts[draft["candidate_id"]] = draft

    for operation in operations:
        if operation["operation_type"] not in HIGH_IMPACT_OPERATION_TYPES:
            continue
        assessment = assessments_by_operation.get(str(operation["operation_id"]))
        policy_unresolved = assessment is not None and assessment["assessment_state"] == "UNRESOLVED"
        operation_unresolved = operation["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED"
        if not (policy_unresolved or operation_unresolved):
            continue
        if policy_unresolved:
            source_entity_id = str(assessment["assessment_id"])
            uncertainty = [str(value) for value in _json_list(assessment["limitations"], "limitations")]
            uncertainty.extend([str(assessment["decision_reason"]), "authorization_not_established"])
            policy_assessment = "UNRESOLVED"
            source_spans: list[dict[str, Any]] = []
        else:
            source_entity_id = str(operation["ast_entity_id"])
            uncertainty = ["operation_resolution_incomplete", "authorization_not_established"]
            policy_assessment = assessment["assessment_state"] if assessment else None
            source_spans = [_span(operation)]
        draft = _new_draft(
            case_id=str(operation["case_id"]),
            candidate_type=CandidateType.UNRESOLVED_HIGH_IMPACT_OPERATION,
            source_entity_id=source_entity_id, target_entity_id=str(operation["operation_id"]),
            inference_method=f"{MG3_INFERENCE_VERSION}:unresolved_high_impact",
            provenance=CandidateProvenance.STATIC_OPERATION_CANDIDATE,
            analysis_status=CandidateAnalysisStatus.UNRESOLVED,
            strength=EvidenceStrength.UNRESOLVED_CONTEXT,
            source_spans=source_spans, sink_spans=[_span(operation)], uncertainty=uncertainty,
            policy_assessment=policy_assessment,
        )
        if assessment is not None:
            _add_evidence(
                draft,
                {
                    "evidence_kind": EvidenceKind.POLICY_ASSESSMENT.value,
                    "entity_id": assessment["assessment_id"],
                    "evidence_ref": f"mg2c:assessment:{assessment['assessment_id']}",
                    "relative_path": None, "line_start": None, "line_end": None,
                    "column_start": None, "column_end": None,
                    "provenance_level": CandidateProvenance.POLICY_ASSESSMENT_CANDIDATE.value,
                    "analysis_status": CandidateAnalysisStatus.UNRESOLVED.value,
                },
            )
        else:
            ast_evidence = _operation_evidence(operation, EvidenceKind.AST_CALLSITE, CandidateAnalysisStatus.UNRESOLVED)
            ast_evidence["entity_id"] = operation["ast_entity_id"]
            _add_evidence(draft, ast_evidence)
        _add_evidence(draft, _operation_evidence(operation, EvidenceKind.HIGH_IMPACT_OPERATION, CandidateAnalysisStatus.UNRESOLVED))
        if draft["candidate_id"] in drafts:
            _merge_draft(drafts[draft["candidate_id"]], draft)
        else:
            drafts[draft["candidate_id"]] = draft

    candidates, evidence = _finalize(drafts)
    for row in candidates:
        counter = counters[str(row["case_id"])]
        counter["candidate_count"] += 1
        counter[f"candidate_type:{row['candidate_type']}"] += 1
        counter[f"analysis_status:{row['analysis_status']}"] += 1
        counter["complete_endpoint_candidate_count"] += 1
        if _json_list(row["source_spans"], "source_spans") and _json_list(row["sink_spans"], "sink_spans"):
            counter["complete_span_candidate_count"] += 1
        counter["requires_human_review_count"] += row["candidate_status"] == CandidateStatus.UNREVIEWED.value
    return candidates, evidence, counters
