from __future__ import annotations

import math
import statistics
from typing import Any, Iterable

from .bias import wilson_interval


TOKEN_METRICS = ("total_tokens", "root_skill_md_tokens")


def _groups(
    cases: list[dict[str, Any]], labels: tuple[str, ...]
) -> Iterable[tuple[str, str, list[dict[str, Any]]]]:
    yield "overall", "all", cases
    for label in labels:
        yield "judgment", label, [row for row in cases if row.get("judgment") == label]
    for field in ("source", "base_category"):
        for value in sorted({str(row[field]) for row in cases if row.get(field) is not None}):
            yield field, value, [row for row in cases if str(row.get(field)) == value]


def context_budget_rows(
    cases: list[dict[str, Any]],
    budgets: tuple[int, ...],
    labels: tuple[str, ...],
    confidence: float,
    tokenizer: str,
) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    for group_type, group_value, subset in _groups(cases, labels):
        for metric in TOKEN_METRICS:
            values = [int(row[metric]) for row in subset if row.get(metric) is not None]
            for budget in budgets:
                overflow = sum(value > budget for value in values)
                low, high = wilson_interval(overflow, len(values), confidence)
                output.append(
                    {
                        "metric": metric,
                        "group_type": group_type,
                        "group_value": group_value,
                        "budget_tokens": budget,
                        "tokenizer": tokenizer,
                        "budget_interpretation": "offline_tokenizer_proxy_not_model_context_limit",
                        "case_count": len(subset),
                        "eligible_case_count": len(values),
                        "missing_case_count": len(subset) - len(values),
                        "overflow_case_count": overflow,
                        "overflow_proportion": overflow / len(values) if values else None,
                        "overflow_ci_low": low,
                        "overflow_ci_high": high,
                        "confidence_level": confidence,
                        "overflow_definition": "token_count_strictly_greater_than_budget",
                    }
                )
    return output


def _quantile(values: list[int], probability: float) -> float | None:
    if not values:
        return None
    if len(values) == 1:
        return float(values[0])
    position = (len(values) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(values[lower])
    return values[lower] * (upper - position) + values[upper] * (position - lower)


def context_distribution_rows(
    cases: list[dict[str, Any]], labels: tuple[str, ...], tokenizer: str
) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    for group_type, group_value, subset in _groups(cases, labels):
        for metric in TOKEN_METRICS:
            values = sorted(int(row[metric]) for row in subset if row.get(metric) is not None)
            output.append(
                {
                    "metric": metric,
                    "group_type": group_type,
                    "group_value": group_value,
                    "tokenizer": tokenizer,
                    "case_count": len(subset),
                    "observed_count": len(values),
                    "missing_count": len(subset) - len(values),
                    "mean": statistics.fmean(values) if values else None,
                    "sd": statistics.stdev(values) if len(values) > 1 else (0.0 if values else None),
                    "min": values[0] if values else None,
                    "p25": _quantile(values, 0.25),
                    "median": _quantile(values, 0.50),
                    "p75": _quantile(values, 0.75),
                    "p90": _quantile(values, 0.90),
                    "p95": _quantile(values, 0.95),
                    "p99": _quantile(values, 0.99),
                    "max": values[-1] if values else None,
                }
            )
    return output
