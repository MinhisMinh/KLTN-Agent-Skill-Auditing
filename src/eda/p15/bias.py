from __future__ import annotations

import json
import math
from collections import Counter, defaultdict
from statistics import NormalDist
from typing import Any


def entropy_bits(counts: list[int]) -> float:
    total = sum(counts)
    if total == 0:
        return 0.0
    return -sum((count / total) * math.log2(count / total) for count in counts if count)


def wilson_interval(successes: int, total: int, confidence: float) -> tuple[float | None, float | None]:
    if total == 0:
        return None, None
    z = NormalDist().inv_cdf(0.5 + confidence / 2)
    proportion = successes / total
    denominator = 1 + z * z / total
    center = (proportion + z * z / (2 * total)) / denominator
    margin = z * math.sqrt(proportion * (1 - proportion) / total + z * z / (4 * total * total)) / denominator
    return max(0.0, center - margin), min(1.0, center + margin)


def source_label_rows(
    cases: list[dict[str, Any]], labels: tuple[str, ...], confidence: float
) -> list[dict[str, Any]]:
    counts = Counter((str(row["source"]), str(row["judgment"])) for row in cases)
    sources = sorted({str(row["source"]) for row in cases})
    output: list[dict[str, Any]] = []
    for source in sources:
        values = [counts[(source, label)] for label in labels]
        total = sum(values)
        entropy = entropy_bits(values)
        nonzero = [value for value in values if value > 0]
        minority = min(nonzero) if nonzero else 0
        for label, count in zip(labels, values):
            low, high = wilson_interval(count, total, confidence)
            output.append(
                {
                    "source": source,
                    "judgment": label,
                    "case_count": count,
                    "source_total": total,
                    "percentage_within_source": 100.0 * count / total if total else None,
                    "proportion_ci_low": low,
                    "proportion_ci_high": high,
                    "confidence_level": confidence,
                    "conditional_label_entropy_bits": entropy,
                    "zero_cell_warning": count == 0,
                    "source_has_all_labels": all(value > 0 for value in values),
                    "is_minority_nonzero_label": count > 0 and count == minority,
                }
            )
    return output


def contingency_statistics(matrix: list[list[int]]) -> dict[str, Any]:
    if not matrix or not matrix[0]:
        return {"n": 0, "chi_square": None, "degrees_of_freedom": 0, "cramers_v": None, "expected_cells_below_5": None}
    rows = len(matrix)
    columns = len(matrix[0])
    if any(len(row) != columns for row in matrix):
        raise ValueError("Contingency matrix must be rectangular")
    row_totals = [sum(row) for row in matrix]
    column_totals = [sum(matrix[row][column] for row in range(rows)) for column in range(columns)]
    total = sum(row_totals)
    if total == 0:
        return {"n": 0, "chi_square": None, "degrees_of_freedom": (rows - 1) * (columns - 1), "cramers_v": None, "expected_cells_below_5": None}
    chi_square = 0.0
    expected_below_5 = 0
    for row in range(rows):
        for column in range(columns):
            expected = row_totals[row] * column_totals[column] / total
            if expected < 5:
                expected_below_5 += 1
            if expected > 0:
                chi_square += (matrix[row][column] - expected) ** 2 / expected
    denominator = total * min(rows - 1, columns - 1)
    cramers_v = math.sqrt(chi_square / denominator) if denominator > 0 else None
    return {
        "n": total,
        "chi_square": chi_square,
        "degrees_of_freedom": (rows - 1) * (columns - 1),
        "cramers_v": cramers_v,
        "expected_cells_below_5": expected_below_5,
    }


def source_contingency(
    cases: list[dict[str, Any]], labels: tuple[str, ...]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    sources = sorted({str(row["source"]) for row in cases})
    counts = Counter((str(row["source"]), str(row["judgment"])) for row in cases)
    matrix = [[counts[(source, label)] for label in labels] for source in sources]
    rows = [
        {"source": source, **{label: counts[(source, label)] for label in labels}, "source_total": sum(counts[(source, label)] for label in labels)}
        for source in sources
    ]
    stats = contingency_statistics(matrix)
    per_source_entropies = {
        source: entropy_bits([counts[(source, label)] for label in labels]) for source in sources
    }
    stats.update(
        source_count=len(sources),
        label_count=len(labels),
        conditional_entropy_judgment_given_source=sum(
            (row["source_total"] / len(cases)) * per_source_entropies[row["source"]]
            for row in rows
        ),
        zero_cell_count=sum(count == 0 for matrix_row in matrix for count in matrix_row),
        sources_missing_labels=[source for source in sources if any(counts[(source, label)] == 0 for label in labels)],
    )
    return rows, stats


def evidence_strength(evidence_type: str) -> str:
    if evidence_type in {"exact_case_fingerprint", "normalized_root_skill_sha256"}:
        return "strong_exact"
    if evidence_type == "dataset_family_id":
        return "dataset_family"
    if evidence_type == "near_root_skill":
        return "weak_near_duplicate"
    return "other"


def summarize_leakage_clusters(
    cases: list[dict[str, Any]], evidence: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    by_cluster: dict[str, list[dict[str, Any]]] = defaultdict(list)
    case_to_cluster: dict[str, str] = {}
    for case in cases:
        cluster_id = str(case.get("leakage_cluster_id") or case["case_id"])
        by_cluster[cluster_id].append(case)
        case_to_cluster[str(case["case_id"])] = cluster_id
    evidence_by_cluster: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in evidence:
        clusters = {case_to_cluster[case_id] for case_id in item.get("case_ids", []) if case_id in case_to_cluster}
        for cluster_id in clusters:
            evidence_by_cluster[cluster_id].append(item)
    output: list[dict[str, Any]] = []
    for cluster_id, members in by_cluster.items():
        labels = Counter(str(member["judgment"]) for member in members)
        sources = Counter(str(member["source"]) for member in members)
        items = evidence_by_cluster.get(cluster_id, [])
        types = sorted({str(item["evidence_type"]) for item in items})
        strengths = Counter(evidence_strength(str(item["evidence_type"])) for item in items)
        output.append(
            {
                "leakage_cluster_id": cluster_id,
                "cluster_size": len(members),
                "case_ids": ";".join(sorted(str(member["case_id"]) for member in members)),
                "judgment_counts": json.dumps(dict(sorted(labels.items())), separators=(",", ":")),
                "source_counts": json.dumps(dict(sorted(sources.items())), separators=(",", ":")),
                "n_judgments": len(labels),
                "n_sources": len(sources),
                "mixed_label": len(labels) > 1,
                "mixed_source": len(sources) > 1,
                "evidence_types": ";".join(types),
                "evidence_record_count": len(items),
                "strong_exact_evidence_count": strengths["strong_exact"],
                "family_evidence_count": strengths["dataset_family"],
                "weak_near_evidence_count": strengths["weak_near_duplicate"],
                "transitive_component_warning": len(members) > 2 and any(strengths.values()),
            }
        )
    output.sort(key=lambda row: (-row["cluster_size"], row["leakage_cluster_id"]))
    mixed = [row for row in output if row["mixed_label"]]
    return output, mixed


def group_summary(values: dict[str, list[str]]) -> dict[str, Any]:
    sizes = sorted((len(set(members)) for members in values.values()), reverse=True)
    non_singleton = [size for size in sizes if size > 1]
    return {
        "group_count": len(sizes),
        "non_singleton_group_count": len(non_singleton),
        "cases_in_non_singleton_groups": sum(non_singleton),
        "largest_group_size": max(sizes, default=0),
    }


def duplicate_evidence_summary(
    cases: list[dict[str, Any]],
    file_rows: list[dict[str, Any]],
    near_rows: list[dict[str, Any]],
    exact_file_rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    exact_cases: dict[str, list[str]] = defaultdict(list)
    families: dict[str, list[str]] = defaultdict(list)
    for case in cases:
        exact_cases[str(case["case_fingerprint_sha256"])].append(str(case["case_id"]))
        if case.get("family_id"):
            families[str(case["family_id"])].append(str(case["case_id"]))
    root_hashes: dict[str, list[str]] = defaultdict(list)
    for row in file_rows:
        if row.get("is_case_root_skill_md") and row.get("normalized_sha256"):
            root_hashes[str(row["normalized_sha256"])].append(str(row["case_id"]))
    near_cases = {str(row["case_id_a"]) for row in near_rows} | {str(row["case_id_b"]) for row in near_rows}
    exact_shared_nonempty = [row for row in exact_file_rows if not row.get("is_empty") and int(row.get("case_count") or 0) > 1]
    items = [
        {"evidence_type": "exact_case_fingerprint", **group_summary(exact_cases)},
        {"evidence_type": "normalized_root_skill_sha256", **group_summary(root_hashes)},
        {"evidence_type": "dataset_family_id", **group_summary(families)},
        {
            "evidence_type": "near_root_skill",
            "group_count": len(near_rows),
            "non_singleton_group_count": len(near_rows),
            "cases_in_non_singleton_groups": len(near_cases),
            "largest_group_size": None,
        },
        {
            "evidence_type": "shared_nonempty_file_sha256",
            "group_count": len(exact_shared_nonempty),
            "non_singleton_group_count": len(exact_shared_nonempty),
            "cases_in_non_singleton_groups": len({case_id for row in exact_shared_nonempty for case_id in row["case_ids"]}),
            "largest_group_size": max((int(row["case_count"]) for row in exact_shared_nonempty), default=0),
        },
    ]
    return items
