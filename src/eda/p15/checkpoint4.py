from __future__ import annotations

import os
import platform
import sys
import time
from datetime import datetime, timezone
from typing import Any

from eda.outputs import write_csv, write_json

from . import __version__
from .config import P15Config
from .context import context_budget_rows, context_distribution_rows
from .io import (
    assert_hashes_unchanged,
    load_inputs,
    load_verified_ground_truth,
    sha256_file,
)
from .labels import label_quality_rows, risk_label_cooccurrence
from .parser_coverage import parser_coverage_rows
from .plots import create_module_c_d_figures
from .report import context_coverage_label_report


def run_checkpoint4(config: P15Config, argv: list[str] | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    config = config.resolved()
    config.validate_paths()
    inputs = load_inputs(config.input_dir, config.labels)
    cases = inputs["case_features.parquet"]
    files = inputs["file_features.parquet"]
    links = inputs["case_label_links.parquet"]
    manifest_input = inputs["dataset_manifest.json"]
    ground_truth_path, ground_truth_hash, ground_truth = load_verified_ground_truth(manifest_input)
    metadata = ground_truth["test_cases"]
    tokenizer = str(manifest_input["parameters"]["tokenizer_resolved"])

    budget_rows = context_budget_rows(
        cases, config.context_budgets, config.labels, config.confidence_level, tokenizer
    )
    distribution_rows = context_distribution_rows(cases, config.labels, tokenizer)
    parser_rows = parser_coverage_rows(cases, files, config.labels)
    quality_rows = label_quality_rows(cases, metadata, links, config.labels)
    cooccurrence_rows = risk_label_cooccurrence(cases, links)

    python = next(
        row for row in parser_rows
        if row["analysis_type"] == "python_ast_summary" and row["group_type"] == "overall"
    )
    case_ast = next(
        row for row in parser_rows
        if row["analysis_type"] == "case_ast_coverage" and row["group_type"] == "overall"
    )
    validation = {
        "case_count": len(cases),
        "metadata_case_count": len(metadata),
        "metadata_case_count_matches": len(metadata) == len(cases),
        "file_count": len(files),
        "label_link_count": len(links),
        "ground_truth_path": str(ground_truth_path),
        "ground_truth_sha256": ground_truth_hash,
        "ground_truth_hash_matches_manifest": ground_truth_hash == manifest_input["inputs"]["ground_truth_sha256"],
        "tokenizer": tokenizer,
        "context_budgets": list(config.context_budgets),
        "context_budget_rows": len(budget_rows),
        "context_distribution_rows": len(distribution_rows),
        "parser_rows": len(parser_rows),
        "label_quality_rows": len(quality_rows),
        "risk_cooccurrence_rows": len(cooccurrence_rows),
        "python_file_count": python["eligible_file_count"],
        "python_parse_success_count": python["success_file_count"],
        "python_parse_error_count": python["error_file_count"],
        "python_counts_reconcile": python["success_file_count"] + python["error_file_count"] == python["eligible_file_count"],
        "cases_without_python_files": case_ast["cases_without_python_files"],
        "cases_without_successful_ast": case_ast["cases_without_successful_ast"],
    }
    required = (
        "metadata_case_count_matches", "ground_truth_hash_matches_manifest", "python_counts_reconcile",
    )
    if not all(validation[key] for key in required):
        raise RuntimeError(f"Checkpoint 4 validation failed: {validation}")

    config.output_dir.mkdir(parents=True, exist_ok=False)
    table_dir = config.output_dir / "tables"
    table_dir.mkdir()
    write_csv(table_dir / "context_budget_analysis.csv", budget_rows)
    write_csv(table_dir / "context_distribution.csv", distribution_rows)
    write_csv(table_dir / "parser_coverage.csv", parser_rows)
    write_csv(table_dir / "label_quality.csv", quality_rows)
    write_csv(table_dir / "risk_label_cooccurrence.csv", cooccurrence_rows)
    write_json(config.output_dir / "context_label_validation.json", validation)
    figures = create_module_c_d_figures(config.output_dir, cases, cooccurrence_rows, config.labels)
    report = context_coverage_label_report(
        tokenizer, budget_rows, distribution_rows, parser_rows, quality_rows, cooccurrence_rows
    )
    (config.output_dir / "context_coverage_label_report.md").write_text(report, encoding="utf-8")

    manifest = {
        "package": {"name": "skilltrustbench-p15", "version": __version__},
        "checkpoint": 4,
        "modules": ["C_context_and_parser_coverage", "D_label_quality"],
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_dir": str(config.input_dir),
        "input_hashes": inputs["hashes"],
        "input_schemas": inputs["schemas"],
        "verified_ground_truth": {"path": str(ground_truth_path), "sha256": ground_truth_hash},
        "parameters": {
            "confidence_level": config.confidence_level,
            "labels": list(config.labels),
            "tokenizer": tokenizer,
            "context_budgets": list(config.context_budgets),
            "budget_status": "offline_tokenizer_proxy_not_model_context_limit",
            "overflow_definition": "token_count_strictly_greater_than_budget",
        },
        "observation_units": {
            "context": "case",
            "parser_success": "eligible_python_file",
            "case_ast_coverage": "case",
            "label_availability": "case",
            "label_cooccurrence": "case",
        },
    }
    write_json(config.output_dir / "p15_manifest.json", manifest)
    assert_hashes_unchanged(config.input_dir, inputs["hashes"])
    if sha256_file(ground_truth_path) != ground_truth_hash:
        raise RuntimeError("Ground truth changed during Checkpoint 4")
    run_log = {
        "status": "completed",
        "checkpoint": 4,
        "argv": argv if argv is not None else sys.argv,
        "working_directory": os.getcwd(),
        "duration_seconds": time.perf_counter() - started,
        "environment": {"python": sys.version, "platform": platform.platform()},
        "counts": {
            "cases": len(cases), "files": len(files), "metadata_cases": len(metadata),
            "context_budget_rows": len(budget_rows), "parser_rows": len(parser_rows),
            "label_quality_rows": len(quality_rows), "risk_cooccurrence_rows": len(cooccurrence_rows),
        },
        "figures": figures,
        "input_artifacts_unchanged": True,
        "ground_truth_unchanged": True,
        "later_checkpoints_executed": False,
    }
    write_json(config.output_dir / "p15_run_log.json", run_log)
    return run_log
