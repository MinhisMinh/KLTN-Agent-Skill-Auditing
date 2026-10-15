from __future__ import annotations

import hashlib
import itertools
import math
from collections import Counter, defaultdict
from typing import Any


SPLITS = ("train", "validation", "test")


def stable_key(seed: int, value: str) -> str:
    return hashlib.sha256(f"{seed}\0{value}".encode("utf-8")).hexdigest()


def allocate_counts(total: int, fractions: tuple[float, float, float]) -> list[int]:
    raw = [total * fraction for fraction in fractions]
    counts = [math.floor(value) for value in raw]
    remainder = total - sum(counts)
    order = sorted(range(len(raw)), key=lambda index: (-(raw[index] - counts[index]), index))
    for index in order[:remainder]:
        counts[index] += 1
    return counts


def assign_random_stratified_split(
    cases: list[dict[str, Any]],
    labels: tuple[str, ...],
    seed: int,
    fractions: tuple[float, float, float],
) -> dict[str, str]:
    by_label: dict[str, list[str]] = defaultdict(list)
    for case in cases:
        by_label[str(case["judgment"])].append(str(case["case_id"]))
    unknown = sorted(set(by_label) - set(labels))
    if unknown:
        raise ValueError(f"Unknown labels in split input: {', '.join(unknown)}")
    assignment: dict[str, str] = {}
    for label in labels:
        members = sorted(by_label.get(label, []), key=lambda case_id: stable_key(seed, f"{label}:{case_id}"))
        counts = allocate_counts(len(members), fractions)
        offset = 0
        for split, count in zip(SPLITS, counts):
            for case_id in members[offset : offset + count]:
                assignment[case_id] = split
            offset += count
    return assignment


def assign_cluster_grouped_split(
    cases: list[dict[str, Any]],
    labels: tuple[str, ...],
    seed: int,
    fractions: tuple[float, float, float],
) -> dict[str, str]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for case in cases:
        group = str(case.get("leakage_cluster_id") or case["case_id"])
        groups[group].append(case)
    total_targets = dict(zip(SPLITS, [len(cases) * fraction for fraction in fractions]))
    global_labels = Counter(str(case["judgment"]) for case in cases)
    label_targets = {
        split: {label: global_labels[label] * fraction for label in labels}
        for split, fraction in zip(SPLITS, fractions)
    }
    totals = Counter()
    label_counts: dict[str, Counter[str]] = {split: Counter() for split in SPLITS}
    group_assignment: dict[str, str] = {}
    ordered = sorted(
        groups.items(),
        key=lambda item: (-len(item[1]), stable_key(seed, item[0]), item[0]),
    )
    for position, (group_id, members) in enumerate(ordered):
        group_labels = Counter(str(member["judgment"]) for member in members)
        if position < len(SPLITS):
            candidates = (SPLITS[position],)
        else:
            candidates = SPLITS
        scored: list[tuple[float, str]] = []
        for split in candidates:
            projected_total = totals[split] + len(members)
            total_error = abs(projected_total - total_targets[split]) / max(total_targets[split], 1.0)
            overfill = max(0.0, projected_total - total_targets[split]) / max(total_targets[split], 1.0)
            label_error = sum(
                abs(label_counts[split][label] + group_labels[label] - label_targets[split][label])
                / max(label_targets[split][label], 1.0)
                for label in labels
            )
            score = total_error + label_error + 3.0 * overfill
            scored.append((score, split))
        chosen = min(scored, key=lambda item: (item[0], SPLITS.index(item[1])))[1]
        group_assignment[group_id] = chosen
        totals[chosen] += len(members)
        label_counts[chosen].update(group_labels)
    return {
        str(case["case_id"]): group_assignment[str(case.get("leakage_cluster_id") or case["case_id"])]
        for case in cases
    }


def validate_no_cluster_leakage(
    cases: list[dict[str, Any]], assignment: dict[str, str]
) -> dict[str, Any]:
    cluster_splits: dict[str, set[str]] = defaultdict(set)
    for case in cases:
        case_id = str(case["case_id"])
        cluster = str(case.get("leakage_cluster_id") or case_id)
        if case_id not in assignment:
            raise ValueError(f"Split assignment is missing {case_id}")
        cluster_splits[cluster].add(assignment[case_id])
    crossing = sorted(cluster for cluster, splits in cluster_splits.items() if len(splits) > 1)
    return {
        "valid": not crossing,
        "crossing_cluster_count": len(crossing),
        "crossing_clusters": crossing,
    }


def split_summary(
    cases: list[dict[str, Any]], assignment: dict[str, str], labels: tuple[str, ...]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    source_values = sorted({str(case["source"]) for case in cases})
    rows: list[dict[str, Any]] = []
    missing_labels: dict[str, list[str]] = {}
    missing_sources: dict[str, list[str]] = {}
    for split in SPLITS:
        members = [case for case in cases if assignment.get(str(case["case_id"])) == split]
        label_counts = Counter(str(case["judgment"]) for case in members)
        source_counts = Counter(str(case["source"]) for case in members)
        missing_labels[split] = [label for label in labels if label_counts[label] == 0]
        missing_sources[split] = [source for source in source_values if source_counts[source] == 0]
        for label in labels:
            rows.append(
                {
                    "split": split,
                    "judgment": label,
                    "case_count": label_counts[label],
                    "split_total": len(members),
                    "percentage_within_split": 100.0 * label_counts[label] / len(members) if members else None,
                }
            )
    details = {
        "case_count": len(assignment),
        "missing_labels_by_split": missing_labels,
        "missing_sources_by_split": missing_sources,
        "all_splits_have_all_labels": all(not values for values in missing_labels.values()),
        "all_splits_have_all_sources": all(not values for values in missing_sources.values()),
    }
    return rows, details


def find_source_holdout(
    cases: list[dict[str, Any]],
    labels: tuple[str, ...],
    fractions: tuple[float, float, float],
) -> tuple[dict[str, str] | None, dict[str, Any]]:
    sources = sorted({str(case["source"]) for case in cases})
    if len(sources) > 12:
        return None, {
            "feasible": False,
            "reason": "Exhaustive source holdout is limited to 12 sources in checkpoint 2.",
            "source_count": len(sources),
        }
    by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for case in cases:
        by_source[str(case["source"])].append(case)
    total_targets = [len(cases) * fraction for fraction in fractions]
    global_labels = Counter(str(case["judgment"]) for case in cases)
    label_targets = [
        {label: global_labels[label] * fraction for label in labels} for fraction in fractions
    ]
    best: tuple[float, tuple[int, ...]] | None = None
    feasible_count = 0
    for choices in itertools.product(range(3), repeat=len(sources)):
        if set(choices) != {0, 1, 2}:
            continue
        totals = [0, 0, 0]
        label_counts = [Counter(), Counter(), Counter()]
        for source, index in zip(sources, choices):
            members = by_source[source]
            totals[index] += len(members)
            label_counts[index].update(str(case["judgment"]) for case in members)
        if any(label_counts[index][label] == 0 for index in range(3) for label in labels):
            continue
        feasible_count += 1
        score = sum(abs(totals[index] - total_targets[index]) / max(total_targets[index], 1.0) for index in range(3))
        score += sum(
            abs(label_counts[index][label] - label_targets[index][label]) / max(label_targets[index][label], 1.0)
            for index in range(3)
            for label in labels
        )
        candidate = (score, choices)
        if best is None or candidate < best:
            best = candidate
    if best is None:
        return None, {
            "feasible": False,
            "reason": "No whole-source assignment preserves class coverage in train, validation and test.",
            "source_count": len(sources),
            "feasible_assignment_count": 0,
        }
    source_assignment = {source: SPLITS[index] for source, index in zip(sources, best[1])}
    assignment = {str(case["case_id"]): source_assignment[str(case["source"])] for case in cases}
    return assignment, {
        "feasible": True,
        "reason": None,
        "source_count": len(sources),
        "feasible_assignment_count": feasible_count,
        "objective_score": best[0],
        "source_assignment": source_assignment,
    }


def evaluate_source_only_baseline(
    cases: list[dict[str, Any]],
    assignment: dict[str, str],
    labels: tuple[str, ...],
    evaluation_split: str = "test",
) -> list[dict[str, Any]]:
    training = [case for case in cases if assignment[str(case["case_id"])] == "train"]
    evaluation = [case for case in cases if assignment[str(case["case_id"])] == evaluation_split]
    global_counts = Counter(str(case["judgment"]) for case in training)
    if not global_counts:
        raise ValueError("Source-only baseline has no training cases")
    fallback = max(labels, key=lambda label: (global_counts[label], -labels.index(label)))
    source_counts: dict[str, Counter[str]] = defaultdict(Counter)
    for case in training:
        source_counts[str(case["source"])][str(case["judgment"])] += 1
    source_prediction = {
        source: max(labels, key=lambda label: (counts[label], -labels.index(label)))
        for source, counts in source_counts.items()
    }
    truth = [str(case["judgment"]) for case in evaluation]
    predictions = [source_prediction.get(str(case["source"]), fallback) for case in evaluation]
    rows: list[dict[str, Any]] = []
    f1_values: list[float] = []
    for label in labels:
        true_positive = sum(actual == label and predicted == label for actual, predicted in zip(truth, predictions))
        false_positive = sum(actual != label and predicted == label for actual, predicted in zip(truth, predictions))
        false_negative = sum(actual == label and predicted != label for actual, predicted in zip(truth, predictions))
        support = true_positive + false_negative
        predicted_count = true_positive + false_positive
        precision = true_positive / predicted_count if predicted_count else None
        recall = true_positive / support if support else None
        if support == 0:
            f1 = None
        elif precision is None or recall is None or precision + recall == 0:
            f1 = 0.0
        else:
            f1 = 2 * precision * recall / (precision + recall)
        if f1 is not None:
            f1_values.append(f1)
        rows.append(
            {
                "metric_scope": "class",
                "evaluation_split": evaluation_split,
                "judgment": label,
                "true_positive": true_positive,
                "false_positive": false_positive,
                "false_negative": false_negative,
                "support": support,
                "predicted_count": predicted_count,
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "macro_f1": None,
                "accuracy": None,
                "evaluation_case_count": len(evaluation),
            }
        )
    rows.append(
        {
            "metric_scope": "overall",
            "evaluation_split": evaluation_split,
            "judgment": None,
            "true_positive": None,
            "false_positive": None,
            "false_negative": None,
            "support": None,
            "predicted_count": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "macro_f1": sum(f1_values) / len(f1_values) if f1_values else None,
            "accuracy": sum(actual == predicted for actual, predicted in zip(truth, predictions)) / len(evaluation) if evaluation else None,
            "evaluation_case_count": len(evaluation),
        }
    )
    return rows


def random_split_leakage(
    cases: list[dict[str, Any]],
    assignment: dict[str, str],
    evidence: list[dict[str, Any]],
) -> dict[str, Any]:
    by_cluster: dict[str, list[str]] = defaultdict(list)
    case_cluster: dict[str, str] = {}
    for case in cases:
        case_id = str(case["case_id"])
        cluster = str(case.get("leakage_cluster_id") or case_id)
        by_cluster[cluster].append(case_id)
        case_cluster[case_id] = cluster
    crossing_clusters = {
        cluster: members
        for cluster, members in by_cluster.items()
        if len(members) > 1 and len({assignment[case_id] for case_id in members}) > 1
    }
    crossing_evidence = Counter()
    total_evidence = Counter()
    for item in evidence:
        evidence_type = str(item["evidence_type"])
        members = [case_id for case_id in item.get("case_ids", []) if case_id in assignment]
        total_evidence[evidence_type] += 1
        if len({assignment[case_id] for case_id in members}) > 1:
            crossing_evidence[evidence_type] += 1
    crossing_cases = {case_id for members in crossing_clusters.values() for case_id in members}
    return {
        "non_singleton_cluster_count": sum(len(members) > 1 for members in by_cluster.values()),
        "crossing_cluster_count": len(crossing_clusters),
        "cases_in_crossing_clusters": len(crossing_cases),
        "fraction_cases_in_crossing_clusters": len(crossing_cases) / len(cases) if cases else None,
        "evidence_records_by_type": dict(sorted(total_evidence.items())),
        "crossing_evidence_records_by_type": dict(sorted(crossing_evidence.items())),
    }
