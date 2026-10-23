"""MG5 classification metrics with explicit undefined values and grouped bootstrap."""
from __future__ import annotations

import math
import random
from collections import defaultdict
from typing import Any

from .mg5_contracts import MG5_EVALUATION_SCHEMA_VERSION


def _safe_div(numerator: float, denominator: float) -> float | None:
    return numerator / denominator if denominator else None


def _f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None or precision + recall == 0:
        return None
    return 2 * precision * recall / (precision + recall)


def _roc_auc(targets: list[int], scores: list[float]) -> float | None:
    positives = [score for target, score in zip(targets, scores) if target == 1]
    negatives = [score for target, score in zip(targets, scores) if target == 0]
    if not positives or not negatives:
        return None
    favorable = 0.0
    for positive in positives:
        for negative in negatives:
            favorable += 1.0 if positive > negative else 0.5 if positive == negative else 0.0
    return favorable / (len(positives) * len(negatives))


def _average_precision(targets: list[int], scores: list[float]) -> float | None:
    positive_count = sum(targets)
    if positive_count == 0:
        return None
    ordered = sorted(zip(scores, targets), key=lambda item: (-item[0], -item[1]))
    true_positive = 0
    precision_sum = 0.0
    for rank, (_, target) in enumerate(ordered, 1):
        if target == 1:
            true_positive += 1
            precision_sum += true_positive / rank
    return precision_sum / positive_count


def classification_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    evaluated = [row for row in rows if row.get("predicted_label") in {0, 1}]
    targets = [int(row["binary_target"]) for row in evaluated]
    predictions = [int(row["predicted_label"]) for row in evaluated]
    probabilities = [
        float(row["predicted_probability"])
        if row.get("predicted_probability") is not None
        else float(row["predicted_label"])
        for row in evaluated
    ]
    tp = sum(target == 1 and prediction == 1 for target, prediction in zip(targets, predictions))
    tn = sum(target == 0 and prediction == 0 for target, prediction in zip(targets, predictions))
    fp = sum(target == 0 and prediction == 1 for target, prediction in zip(targets, predictions))
    fn = sum(target == 1 and prediction == 0 for target, prediction in zip(targets, predictions))
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    negative_recall = _safe_div(tn, tn + fp)
    positive_f1 = _f1(precision, recall)
    negative_precision = _safe_div(tn, tn + fn)
    negative_f1 = _f1(negative_precision, negative_recall)
    macro_values = [value for value in (positive_f1, negative_f1) if value is not None]
    balanced_values = [value for value in (recall, negative_recall) if value is not None]
    return {
        "support": len(rows),
        "evaluated_support": len(evaluated),
        "positive_support": sum(int(row["binary_target"]) == 1 for row in rows),
        "negative_support": sum(int(row["binary_target"]) == 0 for row in rows),
        "coverage": _safe_div(len(evaluated), len(rows)),
        "abstention_rate": _safe_div(len(rows) - len(evaluated), len(rows)),
        "confusion_matrix": {"true_positive": tp, "true_negative": tn, "false_positive": fp, "false_negative": fn},
        "precision": precision,
        "recall": recall,
        "f1": positive_f1,
        "macro_f1": sum(macro_values) / len(macro_values) if len(macro_values) == 2 else None,
        "balanced_accuracy": (
            sum(balanced_values) / len(balanced_values) if len(balanced_values) == 2 else None
        ),
        "pr_auc": _average_precision(targets, probabilities) if evaluated else None,
        "roc_auc": _roc_auc(targets, probabilities) if evaluated else None,
        "undefined_reasons": {
            "precision": None if precision is not None else "no_predicted_positive_edges",
            "recall": None if recall is not None else "no_positive_labels_in_evaluated_subset",
            "macro_f1": None if len(macro_values) == 2 else "both_classes_not_evaluable",
            "balanced_accuracy": None if len(balanced_values) == 2 else "both_classes_not_present",
            "pr_auc": None if evaluated and sum(targets) else "no_positive_labels_or_predictions",
            "roc_auc": None if evaluated and len(set(targets)) == 2 else "both_classes_required",
        },
    }


def _percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round((len(ordered) - 1) * fraction)))
    return ordered[index]


def grouped_bootstrap_intervals(
    rows: list[dict[str, Any]], *, group_field: str = "case_id",
    seed: int = 42, repetitions: int = 500,
) -> dict[str, Any]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        groups[str(row[group_field])].append(row)
    group_ids = sorted(groups)
    if len(group_ids) < 2 or repetitions <= 0:
        return {
            "status": "not_available_insufficient_groups",
            "group_field": group_field, "group_count": len(group_ids),
            "repetitions": repetitions, "intervals": {},
        }
    rng = random.Random(seed)
    samples: dict[str, list[float]] = defaultdict(list)
    for _ in range(repetitions):
        resampled: list[dict[str, Any]] = []
        for _ in group_ids:
            resampled.extend(groups[group_ids[rng.randrange(len(group_ids))]])
        metrics = classification_metrics(resampled)
        for name in ("precision", "recall", "f1", "macro_f1", "balanced_accuracy", "pr_auc", "roc_auc"):
            value = metrics[name]
            if value is not None and math.isfinite(value):
                samples[name].append(float(value))
    return {
        "status": "available_grouped_nonparametric",
        "group_field": group_field, "group_count": len(group_ids),
        "repetitions": repetitions,
        "intervals": {
            name: {
                "lower_95": _percentile(values, 0.025),
                "upper_95": _percentile(values, 0.975),
                "defined_replicates": len(values),
            }
            for name, values in sorted(samples.items())
        },
    }


def evaluate_baseline_predictions(
    rows: list[dict[str, Any]], *, seed: int = 42, bootstrap_repetitions: int = 500,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    grouped: dict[tuple[str, str | None, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[(str(row["baseline_name"]), row.get("ablation_name"), str(row["partition"]))].append(row)
    metrics: dict[str, Any] = {
        "schema_version": MG5_EVALUATION_SCHEMA_VERSION,
        "metric_scope": "classification_over_binary_eligible_reviewed_mg3_candidates",
        "candidate_generation_recall": None,
        "candidate_generation_recall_status": "not_estimable_without_independent_reference_universe",
        "unweighted_metrics_are_conditional_on_reviewed_sample": True,
        "baselines": {},
    }
    by_group_rows: list[dict[str, Any]] = []
    for (name, ablation, partition), selected in sorted(grouped.items(), key=str):
        key = name if ablation is None else f"{name}:{ablation}"
        result = classification_metrics(selected)
        result["grouped_bootstrap_ci_95"] = grouped_bootstrap_intervals(
            selected, seed=seed, repetitions=bootstrap_repetitions
        )
        metrics["baselines"].setdefault(key, {})[partition] = result
        for group_kind, field in (("candidate_type", "candidate_type"), ("evidence_strength", "evidence_strength")):
            values: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for row in selected:
                values[str(row[field])].append(row)
            for value, group_rows in sorted(values.items()):
                group_metrics = classification_metrics(group_rows)
                by_group_rows.append(
                    {
                        "baseline_name": name, "ablation_name": ablation,
                        "partition": partition, "group_kind": group_kind,
                        "group_value": value,
                        **{field_name: group_metrics[field_name] for field_name in (
                            "support", "positive_support", "negative_support", "coverage",
                            "abstention_rate", "precision", "recall", "f1", "macro_f1",
                            "balanced_accuracy", "pr_auc", "roc_auc",
                        )},
                    }
                )
    return metrics, by_group_rows
