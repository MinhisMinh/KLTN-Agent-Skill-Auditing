from __future__ import annotations

import csv
import json
import os
import platform
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from eda.outputs import write_csv, write_json

from . import __version__
from .bias import (
    duplicate_evidence_summary,
    source_contingency,
    source_label_rows,
    summarize_leakage_clusters,
)
from .config import P15Config
from .io import assert_hashes_unchanged, load_inputs
from .plots import create_module_a_figures
from .report import dataset_bias_report
from .splits import (
    SPLITS,
    assign_cluster_grouped_split,
    assign_random_stratified_split,
    evaluate_source_only_baseline,
    find_source_holdout,
    random_split_leakage,
    split_summary,
    validate_no_cluster_leakage,
)


def add_policy(rows: list[dict[str, Any]], policy: str) -> list[dict[str, Any]]:
    return [{"partition_policy": policy, **row} for row in rows]


def split_manifest_rows(
    cases: list[dict[str, Any]],
    random_assignment: dict[str, str],
    grouped_assignment: dict[str, str],
    source_assignment: dict[str, str] | None,
) -> list[dict[str, Any]]:
    return [
        {
            "case_id": case["case_id"],
            "judgment": case["judgment"],
            "source": case["source"],
            "leakage_cluster_id": case["leakage_cluster_id"],
            "random_stratified_split": random_assignment[case["case_id"]],
            "cluster_grouped_split": grouped_assignment[case["case_id"]],
            "source_holdout_split": source_assignment[case["case_id"]] if source_assignment else None,
        }
        for case in sorted(cases, key=lambda row: row["case_id"])
    ]


def cluster_size_distribution(rows: list[dict[str, Any]]) -> list[dict[str, int]]:
    counts = Counter(int(row["cluster_size"]) for row in rows)
    return [
        {"cluster_size": size, "cluster_count": count, "case_count": size * count}
        for size, count in sorted(counts.items())
    ]


def run_checkpoint2(config: P15Config, argv: list[str] | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    config = config.resolved()
    config.validate_paths()
    inputs = load_inputs(config.input_dir, config.labels)
    cases = inputs["case_features.parquet"]
    files = inputs["file_features.parquet"]
    evidence = inputs["leakage_cluster_evidence.json"]
    near_rows = inputs["near_duplicate_root_skills.parquet"]
    exact_file_rows = inputs["exact_duplicate_files.parquet"]

    source_rows = source_label_rows(cases, config.labels, config.confidence_level)
    contingency_rows, source_stats = source_contingency(cases, config.labels)
    cluster_rows, mixed_rows = summarize_leakage_clusters(cases, evidence)
    evidence_rows = duplicate_evidence_summary(cases, files, near_rows, exact_file_rows)

    random_assignment = assign_random_stratified_split(cases, config.labels, config.seed, config.fractions)
    grouped_assignment = assign_cluster_grouped_split(cases, config.labels, config.seed, config.fractions)
    source_assignment, source_holdout_details = find_source_holdout(cases, config.labels, config.fractions)
    random_summary, random_coverage = split_summary(cases, random_assignment, config.labels)
    grouped_summary, grouped_coverage = split_summary(cases, grouped_assignment, config.labels)
    source_summary: list[dict[str, Any]] = []
    source_coverage: dict[str, Any] | None = None
    if source_assignment is not None:
        source_summary, source_coverage = split_summary(cases, source_assignment, config.labels)
    random_cluster_validation = validate_no_cluster_leakage(cases, random_assignment)
    grouped_cluster_validation = validate_no_cluster_leakage(cases, grouped_assignment)
    leakage = random_split_leakage(cases, random_assignment, evidence)

    baseline_rows = add_policy(
        evaluate_source_only_baseline(cases, random_assignment, config.labels),
        "random_stratified",
    ) + add_policy(
        evaluate_source_only_baseline(cases, grouped_assignment, config.labels),
        "leakage_cluster_grouped",
    )
    if source_assignment is not None:
        baseline_rows += add_policy(
            evaluate_source_only_baseline(cases, source_assignment, config.labels),
            "source_holdout",
        )

    split_rows = split_manifest_rows(cases, random_assignment, grouped_assignment, source_assignment)
    split_details = {
        "seed": config.seed,
        "fractions": dict(zip(SPLITS, config.fractions)),
        "random_stratified": {
            "coverage": random_coverage,
            "cluster_leakage": random_cluster_validation,
            "observed_leakage": leakage,
        },
        "cluster_grouped": {
            "coverage": grouped_coverage,
            "cluster_leakage": grouped_cluster_validation,
        },
        "source_holdout": {**source_holdout_details, "coverage": source_coverage},
    }

    validation = {
        "case_rows_unique": len(cases) == len({row["case_id"] for row in cases}),
        "case_count": len(cases),
        "source_label_total": sum(row["case_count"] for row in source_rows),
        "source_label_total_expected": len(cases),
        "source_label_totals_match": sum(row["case_count"] for row in source_rows) == len(cases),
        "split_manifest_rows": len(split_rows),
        "random_assignment_complete": len(random_assignment) == len(cases),
        "grouped_assignment_complete": len(grouped_assignment) == len(cases),
        "grouped_has_no_cluster_leakage": grouped_cluster_validation["valid"],
        "cluster_case_total": sum(row["cluster_size"] for row in cluster_rows),
        "cluster_case_total_matches": sum(row["cluster_size"] for row in cluster_rows) == len(cases),
    }
    if not all(
        validation[key]
        for key in (
            "case_rows_unique",
            "source_label_totals_match",
            "random_assignment_complete",
            "grouped_assignment_complete",
            "grouped_has_no_cluster_leakage",
            "cluster_case_total_matches",
        )
    ):
        raise RuntimeError(f"Checkpoint 2 validation failed: {validation}")

    config.output_dir.mkdir(parents=True, exist_ok=False)
    table_dir = config.output_dir / "tables"
    table_dir.mkdir()
    write_csv(table_dir / "source_label_analysis.csv", source_rows)
    write_csv(table_dir / "source_judgment_contingency.csv", contingency_rows)
    write_csv(table_dir / "source_association_statistics.csv", [source_stats])
    write_csv(table_dir / "duplicate_cluster_summary.csv", cluster_rows)
    write_csv(table_dir / "mixed_label_clusters.csv", mixed_rows)
    write_csv(table_dir / "leakage_evidence_summary.csv", evidence_rows)
    write_csv(table_dir / "cluster_size_distribution.csv", cluster_size_distribution(cluster_rows))
    write_csv(table_dir / "split_manifest.csv", split_rows)
    write_csv(
        table_dir / "split_summary.csv",
        add_policy(random_summary, "random_stratified")
        + add_policy(grouped_summary, "leakage_cluster_grouped")
        + add_policy(source_summary, "source_holdout"),
    )
    write_csv(table_dir / "source_only_baseline_metrics.csv", baseline_rows)
    write_json(config.output_dir / "split_validation.json", {**split_details, "assertions": validation})
    figures = create_module_a_figures(config.output_dir, contingency_rows, cluster_rows, config.labels)

    near_diagnostics = inputs["data_quality_report.json"].get("near_duplicates", {})
    report = dataset_bias_report(
        len(cases), source_stats, source_rows, cluster_rows, mixed_rows, leakage,
        split_details, baseline_rows, near_diagnostics,
    )
    (config.output_dir / "dataset_bias_report.md").write_text(report, encoding="utf-8")
    manifest = {
        "package": {"name": "skilltrustbench-p15", "version": __version__},
        "checkpoint": 2,
        "module": "A_benchmark_bias_and_leakage",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_dir": str(config.input_dir),
        "input_hashes": inputs["hashes"],
        "input_schemas": inputs["schemas"],
        "parameters": {
            "seed": config.seed,
            "fractions": dict(zip(SPLITS, config.fractions)),
            "confidence_level": config.confidence_level,
            "labels": list(config.labels),
            "source_baseline_feature": "source_only_diagnostic_not_deployable",
            "cramers_v": "uncorrected_pearson_chi_square_v1",
            "proportion_interval": "wilson_score_v1",
        },
        "observation_units": {
            "source_label": "case",
            "cluster": "connected_component",
            "split": "case_with_cluster_grouping_where_declared",
        },
    }
    write_json(config.output_dir / "p15_manifest.json", manifest)
    assert_hashes_unchanged(config.input_dir, inputs["hashes"])
    run_log = {
        "status": "completed",
        "checkpoint": 2,
        "argv": argv if argv is not None else sys.argv,
        "working_directory": os.getcwd(),
        "duration_seconds": time.perf_counter() - started,
        "environment": {"python": sys.version, "platform": platform.platform()},
        "counts": {
            "cases": len(cases),
            "sources": source_stats["source_count"],
            "clusters": len(cluster_rows),
            "non_singleton_clusters": sum(row["cluster_size"] > 1 for row in cluster_rows),
            "mixed_label_clusters": len(mixed_rows),
            "split_rows": len(split_rows),
        },
        "figures": figures,
        "input_artifacts_unchanged": True,
        "later_checkpoints_executed": False,
    }
    write_json(config.output_dir / "p15_run_log.json", run_log)
    return run_log

