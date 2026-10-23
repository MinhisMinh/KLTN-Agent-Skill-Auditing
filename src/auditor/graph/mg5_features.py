"""Deterministic, label-free MG5 feature extraction from validated MG2/MG3 evidence."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from typing import Any

from .contracts import canonical_json
from .mg5_contracts import (
    CANDIDATE_FEATURE_SCHEMA,
    FEATURE_ALLOWLIST,
    FORBIDDEN_PREDICTOR_NAMES,
    MG5_FEATURE_SCHEMA_VERSION,
)


def _json_list(value: Any, field: str) -> list[Any]:
    if isinstance(value, list):
        return value
    try:
        parsed = json.loads(str(value))
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ValueError(f"{field} is malformed JSON") from exc
    if not isinstance(parsed, list):
        raise ValueError(f"{field} is not a JSON list")
    return parsed


def _evidence_completeness(source_spans: list[Any], sink_spans: list[Any], evidence: list[Any]) -> str:
    if source_spans and sink_spans and evidence:
        return "COMPLETE_SOURCE_SINK"
    if evidence and (source_spans or sink_spans):
        return "PARTIAL_SPAN"
    return "INCOMPLETE_EVIDENCE"


def _aggregate_flow_status(flows: list[dict[str, Any]]) -> str | None:
    statuses = sorted({str(row["flow_status"]) for row in flows})
    if not statuses:
        return None
    return statuses[0] if len(statuses) == 1 else "MIXED:" + "|".join(statuses)


def _aggregate_flow_kind(flows: list[dict[str, Any]]) -> str | None:
    kinds = sorted({str(row["flow_kind"]) for row in flows})
    if not kinds:
        return None
    return kinds[0] if len(kinds) == 1 else "MIXED:" + "|".join(kinds)


def _operation_values(operation: dict[str, Any] | None) -> tuple[Any, Any, Any]:
    if operation is None:
        return None, None, None
    return (
        operation["operation_type"], operation["resolution_status"],
        operation["analysis_status"],
    )


def build_candidate_features(
    candidates: list[dict[str, Any]],
    evidence_rows: list[dict[str, Any]],
    operations: list[dict[str, Any]],
    flows: list[dict[str, Any]],
    assessments: list[dict[str, Any]],
    coverage_rows: list[dict[str, Any]],
    *, trusted_policy_available: bool,
) -> list[dict[str, Any]]:
    """Build one pre-adjudication feature row per MG3 candidate."""
    candidate_ids = [str(row["candidate_id"]) for row in candidates]
    if len(candidate_ids) != len(set(candidate_ids)):
        raise ValueError("MG3 candidates contain duplicate candidate IDs")
    operation_by_id = {str(row["operation_id"]): row for row in operations}
    if len(operation_by_id) != len(operations):
        raise ValueError("MG2 operations contain duplicate operation IDs")
    assessment_by_id = {str(row["assessment_id"]): row for row in assessments}
    assessments_by_operation: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in assessments:
        assessments_by_operation[str(row["operation_id"])].append(row)
    flows_by_endpoints: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in flows:
        flows_by_endpoints[
            (str(row["case_id"]), str(row["source_operation_id"]), str(row["sink_operation_id"]))
        ].append(row)
    evidence_by_candidate: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in evidence_rows:
        evidence_by_candidate[str(row["candidate_id"])].append(row)
    coverage_by_case = {str(row["case_id"]): row for row in coverage_rows}
    if len(coverage_by_case) != len(coverage_rows):
        raise ValueError("MG3 coverage contains duplicate case IDs")

    output: list[dict[str, Any]] = []
    for candidate in sorted(candidates, key=lambda row: str(row["candidate_id"])):
        candidate_id = str(candidate["candidate_id"])
        case_id = str(candidate["case_id"])
        source_id = str(candidate["source_entity_id"])
        target_id = str(candidate["target_entity_id"])
        source_operation = operation_by_id.get(source_id)
        sink_operation = operation_by_id.get(target_id)
        for endpoint in (source_operation, sink_operation):
            if endpoint is not None and str(endpoint["case_id"]) != case_id:
                raise ValueError("Candidate references a cross-case operation endpoint")
        matching_flows = flows_by_endpoints.get((case_id, source_id, target_id), [])
        assessment = assessment_by_id.get(source_id)
        if assessment is None and sink_operation is not None:
            target_assessments = assessments_by_operation.get(target_id, [])
            if len(target_assessments) == 1:
                assessment = target_assessments[0]
        if assessment is not None and str(assessment["case_id"]) != case_id:
            raise ValueError("Candidate references a cross-case policy assessment")
        candidate_evidence = evidence_by_candidate.get(candidate_id, [])
        if any(str(row["case_id"]) != case_id for row in candidate_evidence):
            raise ValueError("Candidate evidence crosses case boundaries")
        declared_evidence = [
            str(value) for value in _json_list(
                candidate["supporting_evidence_ids"], "supporting_evidence_ids"
            )
        ]
        actual_evidence = sorted(str(row["evidence_id"]) for row in candidate_evidence)
        if sorted(declared_evidence) != actual_evidence:
            raise ValueError("Candidate evidence references do not match normalized evidence rows")
        source_spans = _json_list(candidate["source_spans"], "source_spans")
        sink_spans = _json_list(candidate["sink_spans"], "sink_spans")
        uncertainty = sorted(
            str(value) for value in _json_list(candidate["uncertainty_reasons"], "uncertainty_reasons")
        )
        policy_rules = sorted(
            str(value) for value in _json_list(candidate["policy_rule_refs"], "policy_rule_refs")
        )
        path_lengths = [
            len(_json_list(row["supporting_ast_entity_ids"], "supporting_ast_entity_ids"))
            for row in matching_flows
        ]
        coverage = coverage_by_case.get(case_id)
        source_type, source_resolution, source_analysis = _operation_values(source_operation)
        sink_type, sink_resolution, sink_analysis = _operation_values(sink_operation)
        row = {
            "candidate_id": candidate_id,
            "case_id": case_id,
            "source_entity_id": source_id,
            "target_entity_id": target_id,
            "candidate_type": candidate["candidate_type"],
            "analysis_status": candidate["analysis_status"],
            "evidence_strength": candidate["evidence_strength"],
            "provenance_level": candidate["provenance_level"],
            "source_operation_type": source_type,
            "sink_operation_type": sink_type,
            "source_resolution_status": source_resolution,
            "sink_resolution_status": sink_resolution,
            "source_operation_analysis_status": source_analysis,
            "sink_operation_analysis_status": sink_analysis,
            "flow_status": _aggregate_flow_status(matching_flows),
            "flow_kind": _aggregate_flow_kind(matching_flows),
            "policy_assessment": (
                assessment["assessment_state"] if assessment is not None
                else candidate.get("policy_assessment")
            ),
            "policy_target_status": assessment["target_status"] if assessment is not None else None,
            "evidence_completeness": _evidence_completeness(
                source_spans, sink_spans, declared_evidence
            ),
            "uncertainty_flags": canonical_json(uncertainty),
            "supporting_evidence_count": len(declared_evidence),
            "matching_flow_count": len(matching_flows),
            "static_evidence_path_length": min(path_lengths) if path_lengths else None,
            "uncertainty_count": len(uncertainty),
            "policy_rule_count": len(policy_rules),
            "source_span_present": bool(source_spans),
            "sink_span_present": bool(sink_spans),
            "complete_source_sink_spans": bool(source_spans and sink_spans),
            "has_static_flow": bool(matching_flows),
            "trusted_policy_available": trusted_policy_available,
            "case_operation_count": int(coverage["operation_count"]) if coverage else None,
            "case_flow_count": int(coverage["flow_count"]) if coverage else None,
            "case_policy_assessment_count": (
                int(coverage["policy_assessment_count"]) if coverage else None
            ),
            "case_candidate_count": int(coverage["candidate_count"]) if coverage else None,
            "upstream_unsupported_construct_count": (
                int(coverage["upstream_unsupported_construct_count"]) if coverage else None
            ),
            "upstream_budget_exceeded_file_count": (
                int(coverage["upstream_budget_exceeded_file_count"]) if coverage else None
            ),
            "upstream_not_observed_scope_count": (
                int(coverage["upstream_not_observed_scope_count"]) if coverage else None
            ),
            "feature_lineage": canonical_json(
                {
                    "candidate_id": candidate_id,
                    "evidence_ids": actual_evidence,
                    "source_operation_id": source_id if source_operation is not None else None,
                    "sink_operation_id": target_id if sink_operation is not None else None,
                    "flow_ids": sorted(str(value["flow_id"]) for value in matching_flows),
                    "assessment_id": assessment["assessment_id"] if assessment is not None else None,
                    "coverage_case_id": case_id if coverage is not None else None,
                }
            ),
            "feature_schema_version": MG5_FEATURE_SCHEMA_VERSION,
        }
        output.append(row)
    return output


def validate_feature_rows(
    rows: list[dict[str, Any]], candidates: list[dict[str, Any]],
) -> dict[str, Any]:
    expected_fields = [field.name for field in CANDIDATE_FEATURE_SCHEMA]
    candidate_by_id = {str(row["candidate_id"]): row for row in candidates}
    ids = [str(row.get("candidate_id")) for row in rows]
    duplicate_count = len(ids) - len(set(ids))
    errors: list[str] = []
    invalid_count = 0
    for row in rows:
        candidate = candidate_by_id.get(str(row.get("candidate_id")))
        if (
            list(row) != expected_fields
            or candidate is None
            or row.get("case_id") != candidate.get("case_id")
            or row.get("source_entity_id") != candidate.get("source_entity_id")
            or row.get("target_entity_id") != candidate.get("target_entity_id")
            or row.get("feature_schema_version") != MG5_FEATURE_SCHEMA_VERSION
        ):
            invalid_count += 1
    missing_candidates = len(set(candidate_by_id) - set(ids))
    unknown_candidates = len(set(ids) - set(candidate_by_id))
    forbidden_allowlist = sorted(set(FEATURE_ALLOWLIST) & FORBIDDEN_PREDICTOR_NAMES)
    if duplicate_count:
        errors.append(f"duplicate feature candidate IDs: {duplicate_count}")
    if invalid_count:
        errors.append(f"invalid feature rows: {invalid_count}")
    if missing_candidates:
        errors.append(f"missing candidate feature rows: {missing_candidates}")
    if unknown_candidates:
        errors.append(f"unknown candidate feature rows: {unknown_candidates}")
    if forbidden_allowlist:
        errors.append("forbidden columns occur in the predictive allowlist")
    return {
        "status": "valid" if not errors else "invalid",
        "schema_version": MG5_FEATURE_SCHEMA_VERSION,
        "feature_row_count": len(rows),
        "candidate_count": len(candidates),
        "duplicate_candidate_id_count": duplicate_count,
        "invalid_feature_row_count": invalid_count,
        "missing_candidate_count": missing_candidates,
        "unknown_candidate_count": unknown_candidates,
        "predictive_feature_count": len(FEATURE_ALLOWLIST),
        "forbidden_allowlist_fields": forbidden_allowlist,
        "errors": errors,
    }


def feature_audit(rows: list[dict[str, Any]]) -> dict[str, Any]:
    distributions = {
        field: dict(sorted(Counter(str(row[field]) for row in rows).items()))
        for field in ("candidate_type", "analysis_status", "evidence_strength", "evidence_completeness")
    }
    missingness = {
        field: sum(row.get(field) is None for row in rows)
        for field in FEATURE_ALLOWLIST
    }
    return {
        "row_count": len(rows),
        "case_count": len({str(row["case_id"]) for row in rows}),
        "distributions": distributions,
        "missingness": missingness,
        "trusted_policy_available_count": sum(bool(row["trusted_policy_available"]) for row in rows),
        "static_flow_feature_count": sum(bool(row["has_static_flow"]) for row in rows),
        "complete_source_sink_span_count": sum(bool(row["complete_source_sink_spans"]) for row in rows),
        "contains_labels": False,
        "contains_benchmark_case_labels": False,
    }
