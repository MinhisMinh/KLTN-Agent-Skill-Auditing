from __future__ import annotations

import itertools
import statistics
from collections import Counter, defaultdict
from typing import Any, Iterable


QUALITY_FIELDS = (
    "judgment", "risk_labels", "attack_pattern", "primary_pattern", "source",
    "base_category", "manual_review_required", "previous_judgment",
    "label_rationale", "family_id", "encoding", "trigger_type",
)


def _blank_quality_row(analysis_type: str) -> dict[str, Any]:
    return {
        "analysis_type": analysis_type,
        "field": None,
        "label_type": None,
        "label": None,
        "group_type": None,
        "group_value": None,
        "value": None,
        "denominator_case_count": None,
        "available_case_count": None,
        "missing_case_count": None,
        "proportion": None,
        "case_count": None,
        "mean_labels_per_case": None,
        "median_labels_per_case": None,
        "max_labels_per_case": None,
        "previous_judgment": None,
        "current_judgment": None,
        "notes": None,
    }


def _metadata_groups(
    metadata: list[dict[str, Any]], labels: tuple[str, ...]
) -> Iterable[tuple[str, str, list[dict[str, Any]]]]:
    yield "overall", "all", metadata
    for label in labels:
        yield "judgment", label, [row for row in metadata if row.get("judgment") == label]
    for source in sorted({str(row["source"]) for row in metadata if row.get("source") is not None}):
        yield "source", source, [row for row in metadata if str(row.get("source")) == source]


def label_quality_rows(
    cases: list[dict[str, Any]],
    metadata: list[dict[str, Any]],
    links: list[dict[str, Any]],
    labels: tuple[str, ...],
) -> list[dict[str, Any]]:
    case_ids = {str(row["case_id"]) for row in cases}
    metadata_ids = {str(row["id"]) for row in metadata}
    if metadata_ids != case_ids:
        raise ValueError("Ground-truth metadata IDs do not exactly match case_features case IDs")
    output: list[dict[str, Any]] = []
    for group_type, group_value, subset in _metadata_groups(metadata, labels):
        for field in QUALITY_FIELDS:
            available = sum(field in row and row[field] is not None for row in subset)
            item = _blank_quality_row("field_availability")
            item.update(
                field=field, group_type=group_type, group_value=group_value,
                denominator_case_count=len(subset), available_case_count=available,
                missing_case_count=len(subset) - available,
                proportion=available / len(subset) if subset else None,
                notes="availability_is_conditional_not_assumed_missing_at_random",
            )
            output.append(item)

    for label in labels:
        subset = [row for row in metadata if row.get("judgment") == label]
        counts = Counter(
            "missing" if row.get("manual_review_required") is None
            else str(bool(row["manual_review_required"])).lower()
            for row in subset
        )
        for value in ("true", "false", "missing"):
            item = _blank_quality_row("manual_review_by_judgment")
            item.update(
                field="manual_review_required", group_type="judgment",
                group_value=label, value=value, denominator_case_count=len(subset),
                case_count=counts[value],
                proportion=counts[value] / len(subset) if subset else None,
            )
            output.append(item)

    transitions = Counter(
        (str(row["previous_judgment"]), str(row["judgment"]))
        for row in metadata if row.get("previous_judgment") is not None
    )
    transition_total = sum(transitions.values())
    for (previous, current), count in sorted(transitions.items()):
        item = _blank_quality_row("previous_judgment_transition")
        item.update(
            field="previous_judgment", previous_judgment=previous,
            current_judgment=current, denominator_case_count=transition_total,
            case_count=count, proportion=count / transition_total if transition_total else None,
            notes="conditional_on_previous_judgment_being_available",
        )
        output.append(item)

    link_counts: dict[tuple[str, str], int] = Counter(
        (str(row["case_id"]), str(row["label_type"])) for row in links
    )
    label_types = sorted({str(row["label_type"]) for row in links})
    case_by_id = {str(row["case_id"]): row for row in cases}
    for label_type in label_types:
        for group_type, group_value, ids in [
            ("overall", "all", case_ids),
            *[("judgment", label, {cid for cid, row in case_by_id.items() if row["judgment"] == label}) for label in labels],
        ]:
            counts = [link_counts[(case_id, label_type)] for case_id in ids]
            item = _blank_quality_row("multilabel_summary")
            item.update(
                label_type=label_type, group_type=group_type, group_value=group_value,
                denominator_case_count=len(ids),
                available_case_count=sum(value > 0 for value in counts),
                missing_case_count=sum(value == 0 for value in counts),
                mean_labels_per_case=statistics.fmean(counts) if counts else None,
                median_labels_per_case=statistics.median(counts) if counts else None,
                max_labels_per_case=max(counts) if counts else None,
                notes="zero_means_empty_label_list_for_this_label_type",
            )
            output.append(item)

    frequencies = Counter((str(row["label_type"]), str(row["label"])) for row in links)
    for (label_type, label), count in sorted(frequencies.items()):
        item = _blank_quality_row("label_frequency")
        item.update(
            label_type=label_type, label=label, group_type="overall", group_value="all",
            denominator_case_count=len(cases), case_count=count,
            proportion=count / len(cases) if cases else None,
        )
        output.append(item)
    return output


def risk_label_cooccurrence(
    cases: list[dict[str, Any]], links: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    case_ids = {str(row["case_id"]) for row in cases}
    labels_by_case: dict[str, set[str]] = defaultdict(set)
    universe: set[str] = set()
    for row in links:
        if row.get("label_type") != "risk_labels":
            continue
        case_id = str(row["case_id"])
        label = str(row["label"])
        if case_id in case_ids:
            labels_by_case[case_id].add(label)
            universe.add(label)
    count_by_label = Counter(label for values in labels_by_case.values() for label in values)
    total = len(cases)
    output = []
    for label_a, label_b in itertools.combinations(sorted(universe), 2):
        intersection = sum(
            label_a in labels_by_case[case_id] and label_b in labels_by_case[case_id]
            for case_id in case_ids
        )
        union = count_by_label[label_a] + count_by_label[label_b] - intersection
        expected_probability = (
            (count_by_label[label_a] / total) * (count_by_label[label_b] / total)
            if total else 0.0
        )
        observed_probability = intersection / total if total else 0.0
        output.append(
            {
                "label_a": label_a,
                "label_b": label_b,
                "case_denominator": total,
                "label_a_case_count": count_by_label[label_a],
                "label_b_case_count": count_by_label[label_b],
                "cooccurring_case_count": intersection,
                "jaccard": intersection / union if union else None,
                "lift": observed_probability / expected_probability if expected_probability else None,
            }
        )
    return output
