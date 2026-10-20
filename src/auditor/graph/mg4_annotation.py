"""Deterministic MG4 sampling, annotation, adjudication, and evaluation logic."""
from __future__ import annotations

import csv
import json
import math
import random
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

from .contracts import canonical_json, versioned_stable_id
from .mg4_contracts import (
    MG4_ADJUDICATION_SCHEMA_VERSION,
    MG4_ANNOTATION_SCHEMA_VERSION,
    MG4_EDGE_DATASET_SCHEMA_VERSION,
    MG4_EVALUATION_SCHEMA_VERSION,
    AnnotationStatus,
    AdjudicationStatus,
    EvidenceValidity,
    PolicyVerdict,
    RelationshipVerdict,
    RiskVerdict,
)
from .p1_adapter import sha256_file


VERDICT_FIELDS = (
    "evidence_validity", "relationship_verdict", "policy_verdict", "risk_verdict"
)


def annotation_id(candidate_id: str, reviewer_id: str, review_round: int) -> str:
    return versioned_stable_id(
        MG4_ANNOTATION_SCHEMA_VERSION,
        "annotation",
        candidate_id=candidate_id,
        reviewer_id=reviewer_id,
        review_round=review_round,
    )


def _json_list(value: Any, field: str) -> list[Any]:
    try:
        parsed = json.loads(str(value))
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ValueError(f"{field} is malformed JSON") from exc
    if not isinstance(parsed, list):
        raise ValueError(f"{field} is not a JSON list")
    return parsed


def evidence_completeness(candidate: dict[str, Any]) -> str:
    sources = _json_list(candidate["source_spans"], "source_spans")
    sinks = _json_list(candidate["sink_spans"], "sink_spans")
    evidence = _json_list(candidate["supporting_evidence_ids"], "supporting_evidence_ids")
    if sources and sinks and evidence:
        return "COMPLETE_SOURCE_SINK"
    if evidence and (sources or sinks):
        return "PARTIAL_SPAN"
    return "INCOMPLETE_EVIDENCE"


def graph_size_profile(case_profile: dict[str, Any] | None) -> tuple[int | None, str]:
    if case_profile is None:
        return None, "UNKNOWN_SIZE"
    size = sum(
        int(case_profile.get(field, 0) or 0)
        for field in ("operation_count", "flow_count", "policy_assessment_count")
    )
    if size < 10:
        bucket = "SMALL_LT_10"
    elif size < 50:
        bucket = "MEDIUM_10_49"
    else:
        bucket = "LARGE_GE_50"
    return size, bucket


def sampling_stratum(
    candidate: dict[str, Any], case_profile: dict[str, Any] | None = None,
) -> str:
    policy = candidate.get("policy_assessment") or "NO_POLICY_STATE"
    _, size_bucket = graph_size_profile(case_profile)
    return "|".join(
        (
            str(candidate["candidate_type"]), str(candidate["analysis_status"]),
            evidence_completeness(candidate), str(policy), size_bucket,
        )
    )


def load_split_map(path: Path) -> tuple[dict[str, dict[str, str]], dict[str, Any]]:
    """Load only grouping/partition columns; labels and sources never leave the reader."""
    path = path.expanduser().resolve()
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        required = {"case_id", "leakage_cluster_id", "cluster_grouped_split"}
        if reader.fieldnames is None or not required <= set(reader.fieldnames):
            raise ValueError("Split manifest lacks required group-aware columns")
        rows = [
            {
                "case_id": str(row["case_id"]),
                "leakage_group_id": str(row["leakage_cluster_id"]),
                "partition": str(row["cluster_grouped_split"]),
            }
            for row in reader
        ]
    mapping = {row["case_id"]: row for row in rows}
    if len(mapping) != len(rows):
        raise ValueError("Split manifest contains duplicate case IDs")
    group_partitions: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        if row["partition"] not in {"train", "validation", "test"}:
            raise ValueError("Split manifest contains an unsupported partition")
        group_partitions[row["leakage_group_id"]].add(row["partition"])
    crossing = sorted(group for group, values in group_partitions.items() if len(values) > 1)
    if crossing:
        raise ValueError(f"Grouped split has crossing leakage groups: {len(crossing)}")
    return mapping, {
        "path": str(path), "sha256": sha256_file(path), "row_count": len(rows),
        "columns_used": sorted(required), "crossing_group_count": 0,
    }


def _family_aware_order(
    rows: list[dict[str, Any]], rng: random.Random, split_map: dict[str, dict[str, str]],
) -> list[dict[str, Any]]:
    by_group: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        group = split_map.get(str(row["case_id"]), {}).get("leakage_group_id", str(row["case_id"]))
        by_group[group].append(row)
    groups = sorted(by_group)
    rng.shuffle(groups)
    for group in groups:
        rng.shuffle(by_group[group])
    ordered: list[dict[str, Any]] = []
    while groups:
        remaining: list[str] = []
        for group in groups:
            ordered.append(by_group[group].pop())
            if by_group[group]:
                remaining.append(group)
        groups = remaining
    return ordered


def sample_candidates(
    candidates: list[dict[str, Any]], *, sample_size: int, seed: int,
    mode: str = "stratified", split_map: dict[str, dict[str, str]] | None = None,
    family_aware: bool = False,
    case_profiles: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if sample_size < 0:
        raise ValueError("sample_size must be non-negative")
    if mode not in {"random", "stratified"}:
        raise ValueError("sampling mode must be random or stratified")
    if family_aware and split_map is None:
        raise ValueError("family-aware sampling requires a split manifest")
    population = sorted(candidates, key=lambda row: str(row["candidate_id"]))
    size = min(sample_size, len(population))
    rng = random.Random(seed)
    if mode == "random":
        ordered = list(population)
        if family_aware:
            ordered = _family_aware_order(ordered, rng, split_map or {})
        else:
            rng.shuffle(ordered)
        selected = ordered[:size]
    else:
        strata: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in population:
            profile = (case_profiles or {}).get(str(row["case_id"]))
            strata[sampling_stratum(row, profile)].append(row)
        ordered_by_stratum: dict[str, list[dict[str, Any]]] = {}
        for name in sorted(strata):
            values = strata[name]
            if family_aware:
                ordered_by_stratum[name] = _family_aware_order(values, rng, split_map or {})
            else:
                values = list(values)
                rng.shuffle(values)
                ordered_by_stratum[name] = values
        selected = []
        active = sorted(ordered_by_stratum)
        rng.shuffle(active)
        while active and len(selected) < size:
            remaining: list[str] = []
            for name in active:
                if len(selected) >= size:
                    break
                selected.append(ordered_by_stratum[name].pop())
                if ordered_by_stratum[name]:
                    remaining.append(name)
            active = remaining
    selected.sort(key=lambda row: str(row["candidate_id"]))
    population_distribution = Counter(
        sampling_stratum(row, (case_profiles or {}).get(str(row["case_id"])))
        for row in population
    )
    sample_distribution = Counter(
        sampling_stratum(row, (case_profiles or {}).get(str(row["case_id"])))
        for row in selected
    )
    return selected, {
        "sampling_mode": mode,
        "seed": seed,
        "requested_sample_size": sample_size,
        "population_size": len(population),
        "sample_size": len(selected),
        "family_aware": family_aware,
        "population_distribution": dict(sorted(population_distribution.items())),
        "sample_distribution": dict(sorted(sample_distribution.items())),
        "sample_minus_population_fraction": {
            name: (
                sample_distribution[name] / len(selected) if selected else 0.0
            ) - (population_distribution[name] / len(population) if population else 0.0)
            for name in sorted(population_distribution)
        },
    }


def build_queue_rows(
    selected: list[dict[str, Any]], evidence_rows: list[dict[str, Any]],
    *, candidate_hash: str, split_map: dict[str, dict[str, str]] | None = None,
    case_profiles: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    evidence_by_candidate: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for evidence in evidence_rows:
        evidence_by_candidate[str(evidence["candidate_id"])].append(evidence)
    rows: list[dict[str, Any]] = []
    for position, candidate in enumerate(selected, 1):
        case_info = (split_map or {}).get(str(candidate["case_id"]), {})
        case_profile = (case_profiles or {}).get(str(candidate["case_id"]))
        graph_size, graph_size_bucket = graph_size_profile(case_profile)
        summaries = [
            {
                "evidence_id": row["evidence_id"], "evidence_kind": row["evidence_kind"],
                "entity_id": row["entity_id"], "evidence_ref": row["evidence_ref"],
                "relative_path": row["relative_path"], "line_start": row["line_start"],
                "line_end": row["line_end"], "column_start": row["column_start"],
                "column_end": row["column_end"], "analysis_status": row["analysis_status"],
            }
            for row in sorted(
                evidence_by_candidate.get(str(candidate["candidate_id"]), []),
                key=lambda item: str(item["evidence_id"]),
            )
        ]
        rows.append(
            {
                "queue_position": position,
                "candidate_id": candidate["candidate_id"], "case_id": candidate["case_id"],
                "candidate_type": candidate["candidate_type"],
                "source_entity_id": candidate["source_entity_id"],
                "target_entity_id": candidate["target_entity_id"],
                "analysis_status": candidate["analysis_status"],
                "evidence_strength": candidate["evidence_strength"],
                "inference_method": candidate["inference_method"],
                "provenance_level": candidate["provenance_level"],
                "source_spans": candidate["source_spans"], "sink_spans": candidate["sink_spans"],
                "uncertainty_reasons": candidate["uncertainty_reasons"],
                "policy_rule_refs": candidate["policy_rule_refs"],
                "policy_assessment": candidate["policy_assessment"],
                "supporting_evidence_ids": candidate["supporting_evidence_ids"],
                "evidence_summary": canonical_json(summaries),
                "evidence_completeness": evidence_completeness(candidate),
                "case_graph_size_proxy": graph_size,
                "graph_size_bucket": graph_size_bucket,
                "sampling_stratum": sampling_stratum(candidate, case_profile),
                "leakage_group_id": case_info.get("leakage_group_id"),
                "partition": case_info.get("partition"),
                "source_artifact_hash": candidate_hash,
            }
        )
    return rows


def annotation_template_rows(queue_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "annotation_id": "", "candidate_id": row["candidate_id"],
            "case_id": row["case_id"], "candidate_type": row["candidate_type"],
            "annotation_schema_version": MG4_ANNOTATION_SCHEMA_VERSION,
            "evidence_validity": "", "relationship_verdict": "", "policy_verdict": "",
            "risk_verdict": "", "reviewer_id": "", "review_timestamp": "",
            "review_round": "", "review_notes": "",
            "supporting_evidence_ids": row["supporting_evidence_ids"],
            "source_artifact_hash": row["source_artifact_hash"],
            "annotation_status": "",
        }
        for row in queue_rows
    ]


def _valid_timestamp(value: str) -> bool:
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except (TypeError, ValueError):
        return False


def validate_annotations(
    annotations: list[dict[str, Any]], candidates: list[dict[str, Any]],
    *, candidate_hash: str,
) -> dict[str, Any]:
    candidate_by_id = {str(row["candidate_id"]): row for row in candidates}
    errors: list[str] = []
    annotation_ids = [str(row.get("annotation_id", "")) for row in annotations]
    duplicate_ids = len(annotation_ids) - len(set(annotation_ids))
    review_keys = []
    for row in annotations:
        try:
            parsed_round = int(row.get("review_round", 0) or 0)
        except (TypeError, ValueError):
            parsed_round = 0
        review_keys.append(
            (str(row.get("candidate_id")), str(row.get("reviewer_id")), parsed_round)
        )
    duplicate_reviews = len(review_keys) - len(set(review_keys))
    if duplicate_ids:
        errors.append(f"duplicate annotation IDs: {duplicate_ids}")
    if duplicate_reviews:
        errors.append(f"duplicate candidate/reviewer/round annotations: {duplicate_reviews}")
    allowed_evidence = {item.value for item in EvidenceValidity}
    allowed_relationship = {item.value for item in RelationshipVerdict}
    allowed_policy = {item.value for item in PolicyVerdict}
    allowed_risk = {item.value for item in RiskVerdict}
    allowed_status = {item.value for item in AnnotationStatus}
    unknown_candidates = invalid_rows = invalid_evidence_refs = stale_hashes = 0
    completed_by_candidate: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in annotations:
        candidate = candidate_by_id.get(str(row.get("candidate_id")))
        if candidate is None:
            unknown_candidates += 1
            continue
        try:
            review_round = int(row["review_round"])
            references = sorted(str(value) for value in _json_list(row["supporting_evidence_ids"], "supporting_evidence_ids"))
            candidate_refs = sorted(str(value) for value in _json_list(candidate["supporting_evidence_ids"], "supporting_evidence_ids"))
        except (KeyError, TypeError, ValueError):
            invalid_rows += 1
            continue
        if not set(references) <= set(candidate_refs):
            invalid_evidence_refs += 1
        status = str(row.get("annotation_status"))
        expected_id = annotation_id(str(row["candidate_id"]), str(row.get("reviewer_id")), review_round)
        if (
            row.get("annotation_id") != expected_id
            or row.get("case_id") != candidate["case_id"]
            or row.get("candidate_type") != candidate["candidate_type"]
            or row.get("annotation_schema_version") != MG4_ANNOTATION_SCHEMA_VERSION
            or row.get("evidence_validity") not in allowed_evidence
            or row.get("relationship_verdict") not in allowed_relationship
            or row.get("policy_verdict") not in allowed_policy
            or row.get("risk_verdict") not in allowed_risk
            or not str(row.get("reviewer_id", "")).strip()
            or not _valid_timestamp(str(row.get("review_timestamp", "")))
            or review_round < 1
            or status not in allowed_status
            or (status == AnnotationStatus.FINAL_ADJUDICATION.value and review_round < 3)
            or (status != AnnotationStatus.FINAL_ADJUDICATION.value and review_round >= 3)
        ):
            invalid_rows += 1
        if row.get("source_artifact_hash") != candidate_hash:
            stale_hashes += 1
        if status in {AnnotationStatus.COMPLETED.value, AnnotationStatus.FINAL_ADJUDICATION.value}:
            completed_by_candidate[str(row["candidate_id"])].append(row)
    conflicting_candidates = 0
    repeated_independent_reviewer_count = 0
    duplicate_independent_round_count = 0
    duplicate_final_adjudication_count = 0
    invalid_final_adjudication_context_count = 0
    for rows in completed_by_candidate.values():
        independent = [row for row in rows if row["annotation_status"] == AnnotationStatus.COMPLETED.value]
        final = [row for row in rows if row["annotation_status"] == AnnotationStatus.FINAL_ADJUDICATION.value]
        reviewer_ids = [str(row["reviewer_id"]) for row in independent]
        independent_rounds = [int(row["review_round"]) for row in independent]
        repeated_independent_reviewer_count += len(reviewer_ids) - len(set(reviewer_ids))
        duplicate_independent_round_count += len(independent_rounds) - len(set(independent_rounds))
        duplicate_final_adjudication_count += max(0, len(final) - 1)
        verdict_count = len({tuple(row[field] for field in VERDICT_FIELDS) for row in independent})
        if len(independent) >= 2 and verdict_count > 1:
            conflicting_candidates += 1
        if final and (len(independent) < 2 or verdict_count <= 1):
            invalid_final_adjudication_context_count += 1
    if unknown_candidates:
        errors.append(f"unknown candidate annotations: {unknown_candidates}")
    if invalid_rows:
        errors.append(f"invalid annotation rows: {invalid_rows}")
    if invalid_evidence_refs:
        errors.append(f"invalid evidence references: {invalid_evidence_refs}")
    if stale_hashes:
        errors.append(f"stale candidate artifact hashes: {stale_hashes}")
    if repeated_independent_reviewer_count:
        errors.append(
            f"repeated reviewers in independent review slots: {repeated_independent_reviewer_count}"
        )
    if duplicate_independent_round_count:
        errors.append(
            f"duplicate independent review rounds: {duplicate_independent_round_count}"
        )
    if duplicate_final_adjudication_count:
        errors.append(f"duplicate final adjudications: {duplicate_final_adjudication_count}")
    if invalid_final_adjudication_context_count:
        errors.append(
            "final adjudication without two conflicting independent reviews: "
            f"{invalid_final_adjudication_context_count}"
        )
    return {
        "schema_version": MG4_ANNOTATION_SCHEMA_VERSION,
        "status": "valid" if not errors else "invalid",
        "annotation_count": len(annotations),
        "reviewed_candidate_count": len(completed_by_candidate),
        "unreviewed_candidate_count": len(candidate_by_id) - len(completed_by_candidate),
        "duplicate_annotation_id_count": duplicate_ids,
        "duplicate_review_count": duplicate_reviews,
        "unknown_candidate_count": unknown_candidates,
        "invalid_annotation_count": invalid_rows,
        "invalid_evidence_reference_count": invalid_evidence_refs,
        "stale_artifact_hash_count": stale_hashes,
        "conflicting_candidate_count": conflicting_candidates,
        "repeated_independent_reviewer_count": repeated_independent_reviewer_count,
        "duplicate_independent_round_count": duplicate_independent_round_count,
        "duplicate_final_adjudication_count": duplicate_final_adjudication_count,
        "invalid_final_adjudication_context_count": invalid_final_adjudication_context_count,
        "errors": errors,
    }


def _binary_mapping(row: dict[str, Any], status: AdjudicationStatus) -> tuple[int | None, str | None, bool]:
    if status not in {AdjudicationStatus.CONSENSUS, AdjudicationStatus.ADJUDICATED}:
        return None, "not_consensus_or_adjudicated", False
    if row["evidence_validity"] != EvidenceValidity.VALID.value:
        return None, "evidence_not_valid", False
    if row["relationship_verdict"] != RelationshipVerdict.SUPPORTED.value:
        return None, "relationship_not_supported", False
    if row["risk_verdict"] == RiskVerdict.CONFIRMED_RISK.value:
        return 1, None, False
    if row["risk_verdict"] == RiskVerdict.BENIGN_OR_AUTHORIZED.value:
        return 0, None, True
    return None, "risk_uncertain", False


def adjudicate_annotations(
    annotations: list[dict[str, Any]], candidates: list[dict[str, Any]],
    *, candidate_hash: str,
) -> list[dict[str, Any]]:
    validation = validate_annotations(annotations, candidates, candidate_hash=candidate_hash)
    if validation["status"] != "valid":
        raise ValueError("Annotation validation failed: " + "; ".join(validation["errors"]))
    candidate_by_id = {str(row["candidate_id"]): row for row in candidates}
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in annotations:
        if row["annotation_status"] != AnnotationStatus.DRAFT.value:
            grouped[str(row["candidate_id"])].append(row)
    output: list[dict[str, Any]] = []
    for candidate_id in sorted(grouped):
        rows = sorted(grouped[candidate_id], key=lambda row: (int(row["review_round"]), str(row["reviewer_id"]), str(row["annotation_id"])))
        independent = [row for row in rows if row["annotation_status"] == AnnotationStatus.COMPLETED.value]
        final = [row for row in rows if row["annotation_status"] == AnnotationStatus.FINAL_ADJUDICATION.value]
        verdict_source: dict[str, Any] | None = None
        adjudicator_id = adjudication_timestamp = None
        if len(independent) == 1:
            status = AdjudicationStatus.SINGLE_REVIEW
            verdict_source = independent[0]
        elif len(independent) >= 2 and len({tuple(row[field] for field in VERDICT_FIELDS) for row in independent}) == 1:
            status = AdjudicationStatus.CONSENSUS
            verdict_source = independent[0]
        elif final:
            status = AdjudicationStatus.ADJUDICATED
            verdict_source = final[-1]
            adjudicator_id = verdict_source["reviewer_id"]
            adjudication_timestamp = verdict_source["review_timestamp"]
        else:
            status = AdjudicationStatus.UNRESOLVED_DISAGREEMENT
        values = {
            field: verdict_source[field] if verdict_source is not None else None
            for field in VERDICT_FIELDS
        }
        binary_target, exclusion_reason, verified_negative = _binary_mapping(values, status)
        contributor_ids = sorted(str(row["annotation_id"]) for row in rows)
        candidate = candidate_by_id[candidate_id]
        output.append(
            {
                "adjudication_id": versioned_stable_id(
                    MG4_ADJUDICATION_SCHEMA_VERSION, "adjudication",
                    candidate_id=candidate_id, annotation_ids=contributor_ids,
                    adjudication_status=status.value,
                ),
                "candidate_id": candidate_id, "case_id": candidate["case_id"],
                "candidate_type": candidate["candidate_type"], **values,
                "contributing_annotation_ids": canonical_json(contributor_ids),
                "adjudicator_id": adjudicator_id,
                "adjudication_timestamp": adjudication_timestamp,
                "adjudication_status": status.value,
                "binary_target": binary_target,
                "binary_exclusion_reason": exclusion_reason,
                "verified_negative": verified_negative,
                "source_artifact_hash": candidate_hash,
                "schema_version": MG4_ADJUDICATION_SCHEMA_VERSION,
            }
        )
    return output


def _cohen_kappa(pairs: list[tuple[str, str]]) -> float | None:
    if not pairs:
        return None
    observed = sum(left == right for left, right in pairs) / len(pairs)
    left_counts = Counter(left for left, _ in pairs)
    right_counts = Counter(right for _, right in pairs)
    categories = set(left_counts) | set(right_counts)
    expected = sum(
        left_counts[value] / len(pairs) * right_counts[value] / len(pairs)
        for value in categories
    )
    if math.isclose(expected, 1.0):
        return None
    return (observed - expected) / (1.0 - expected)


def agreement_metrics(annotations: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in annotations:
        if row.get("annotation_status") == AnnotationStatus.COMPLETED.value:
            grouped[str(row["candidate_id"])].append(row)
    paired = [sorted(rows, key=lambda row: str(row["reviewer_id"])) for rows in grouped.values() if len(rows) == 2]
    dimensions: dict[str, Any] = {}
    for field in VERDICT_FIELDS:
        pairs = [(rows[0][field], rows[1][field]) for rows in paired]
        dimensions[field] = {
            "pair_count": len(pairs),
            "raw_agreement": sum(left == right for left, right in pairs) / len(pairs) if pairs else None,
            "cohen_kappa": _cohen_kappa(pairs),
            "disagreement_count": sum(left != right for left, right in pairs),
        }
    return {
        "paired_candidate_count": len(paired),
        "status": "available" if paired else "insufficient_independent_reviews",
        "dimensions": dimensions,
    }


def _bootstrap_precision(labels: list[int], *, seed: int, repetitions: int) -> list[float] | None:
    if len(labels) < 2 or repetitions <= 0:
        return None
    rng = random.Random(seed)
    values = []
    for _ in range(repetitions):
        sample = [labels[rng.randrange(len(labels))] for _ in labels]
        values.append(sum(sample) / len(sample))
    values.sort()
    lower = values[max(0, int(0.025 * repetitions) - 1)]
    upper = values[min(repetitions - 1, int(0.975 * repetitions))]
    return [lower, upper]


def evaluate_candidates(
    candidates: list[dict[str, Any]], adjudicated: list[dict[str, Any]],
    *, reference_rows: list[dict[str, Any]] | None = None,
    reference_complete: bool = False, seed: int = 42, bootstrap_repetitions: int = 1000,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    eligible = [row for row in adjudicated if row.get("binary_target") in {0, 1}]
    labels = [int(row["binary_target"]) for row in eligible]
    precision = sum(labels) / len(labels) if labels else None
    recall = f1 = None
    positive_keys: set[tuple[Any, ...]] = set()
    true_positive_keys: set[tuple[Any, ...]] = set()
    recall_status = "not_estimable_candidate_only_review"
    if reference_complete and reference_rows is not None:
        positive_keys = {
            (row["case_id"], row["candidate_type"], row["source_entity_id"], row["target_entity_id"])
            for row in reference_rows if row.get("risk_verdict") == RiskVerdict.CONFIRMED_RISK.value
        }
        candidate_keys = {
            (row["case_id"], row["candidate_type"], row["source_entity_id"], row["target_entity_id"])
            for row in candidates
        }
        true_positive_keys = positive_keys & candidate_keys
        recall = len(true_positive_keys) / len(positive_keys) if positive_keys else None
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision is not None and recall is not None and precision + recall > 0 else None
        )
        recall_status = "estimable_from_declared_complete_independent_reference"
    reviewed_ids = {str(row["candidate_id"]) for row in adjudicated}
    evidence_valid = sum(row.get("evidence_validity") == EvidenceValidity.VALID.value for row in adjudicated)
    excluded = len(adjudicated) - len(eligible)
    unresolved_adjudications = sum(
        row.get("adjudication_status") == AdjudicationStatus.UNRESOLVED_DISAGREEMENT.value
        for row in adjudicated
    )
    metrics = {
        "schema_version": MG4_EVALUATION_SCHEMA_VERSION,
        "population_candidate_count": len(candidates),
        "reviewed_candidate_count": len(reviewed_ids),
        "candidate_coverage": len(reviewed_ids) / len(candidates) if candidates else None,
        "binary_eligible_count": len(eligible),
        "confirmed_risk_count": sum(labels),
        "benign_or_authorized_count": len(labels) - sum(labels),
        "precision": precision,
        "precision_ci_95": _bootstrap_precision(labels, seed=seed, repetitions=bootstrap_repetitions),
        "recall": recall, "f1": f1, "recall_status": recall_status,
        "evidence_validity_rate": evidence_valid / len(adjudicated) if adjudicated else None,
        "uncertain_or_unresolved_rate": excluded / len(adjudicated) if adjudicated else None,
        "unresolved_adjudication_rate": (
            unresolved_adjudications / len(adjudicated) if adjudicated else None
        ),
        "confusion_matrix": {
            "true_positive_reviewed": sum(labels),
            "false_positive_reviewed": len(labels) - sum(labels),
            "false_negative_reference": (
                len(positive_keys - true_positive_keys) if reference_complete else None
            ),
            "true_negative": None,
            "scope_note": "All MG3 candidates are predicted edges; true negatives are not established.",
        },
        "reference_complete": reference_complete,
    }
    candidate_type_counts = Counter(str(row["candidate_type"]) for row in candidates)
    reviewed_by_type: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in adjudicated:
        reviewed_by_type[str(row["candidate_type"])].append(row)
    category_rows: list[dict[str, Any]] = []
    for candidate_type in sorted(candidate_type_counts):
        rows = reviewed_by_type[candidate_type]
        type_labels = [int(row["binary_target"]) for row in rows if row.get("binary_target") in {0, 1}]
        type_precision = sum(type_labels) / len(type_labels) if type_labels else None
        type_positive_keys = {key for key in positive_keys if key[1] == candidate_type}
        type_true_positive_keys = {
            key for key in true_positive_keys if key[1] == candidate_type
        }
        type_recall = (
            len(type_true_positive_keys) / len(type_positive_keys)
            if reference_complete and type_positive_keys else None
        )
        type_f1 = (
            2 * type_precision * type_recall / (type_precision + type_recall)
            if type_precision is not None
            and type_recall is not None
            and type_precision + type_recall > 0
            else None
        )
        category_rows.append(
            {
                "candidate_type": candidate_type,
                "population_candidate_count": candidate_type_counts[candidate_type],
                "reviewed_candidate_count": len(rows),
                "binary_eligible_count": len(type_labels),
                "confirmed_risk_count": sum(type_labels),
                "benign_or_authorized_count": len(type_labels) - sum(type_labels),
                "uncertain_or_excluded_count": len(rows) - len(type_labels),
                "precision": type_precision,
                "recall": type_recall,
                "f1": type_f1,
                "recall_status": recall_status,
            }
        )
    return metrics, category_rows


def build_edge_dataset(
    candidates: list[dict[str, Any]], adjudicated: list[dict[str, Any]],
    split_map: dict[str, dict[str, str]],
) -> list[dict[str, Any]]:
    candidate_by_id = {str(row["candidate_id"]): row for row in candidates}
    rows: list[dict[str, Any]] = []
    for label in adjudicated:
        if label.get("binary_target") not in {0, 1}:
            continue
        candidate = candidate_by_id.get(str(label["candidate_id"]))
        if candidate is None:
            raise ValueError("Adjudicated label references an unknown candidate")
        case_info = split_map.get(str(candidate["case_id"]))
        if case_info is None:
            raise ValueError("Candidate case is missing from the grouped split")
        target = int(label["binary_target"])
        if target == 0 and label.get("verified_negative") is not True:
            raise ValueError("Negative edge lacks independently reviewed verified-negative status")
        rows.append(
            {
                "candidate_id": candidate["candidate_id"], "case_id": candidate["case_id"],
                "candidate_type": candidate["candidate_type"],
                "analysis_status": candidate["analysis_status"],
                "evidence_strength": candidate["evidence_strength"],
                "partition": case_info["partition"], "binary_target": target,
                "verified_negative": bool(label["verified_negative"]),
                "label_basis": "adjudicated_confirmed_risk" if target == 1 else "adjudicated_benign_or_authorized",
                "schema_version": MG4_EDGE_DATASET_SCHEMA_VERSION,
            }
        )
    rows.sort(key=lambda row: (row["partition"], row["case_id"], row["candidate_id"]))
    return rows
