from __future__ import annotations

import os
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from eda.outputs import write_csv, write_json

from . import __version__
from .config import P15Config
from .io import assert_hashes_unchanged, load_inputs
from .plots import create_module_b_figure
from .report import security_signal_report
from .security import (
    RULE_SPECS,
    analyze_security_signals,
    security_by_size,
    security_by_source,
    security_by_source_judgment,
    validate_rule_registry,
)


def _overall(rows: list[dict[str, Any]], scope: str) -> list[dict[str, Any]]:
    return [
        row for row in rows
        if row["signal_scope"] == scope and row["stratum_type"] == "overall"
    ]


def run_checkpoint3(config: P15Config, argv: list[str] | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    config = config.resolved()
    config.validate_paths()
    inputs = load_inputs(config.input_dir, config.labels)
    cases = inputs["case_features.parquet"]
    files = inputs["file_features.parquet"]
    findings = inputs["security_features.parquet"]
    validate_rule_registry(findings)

    analysis_rows = analyze_security_signals(
        cases, files, findings, config.labels, config.confidence_level
    )
    source_rows = security_by_source(
        cases, files, findings, RULE_SPECS, config.confidence_level
    )
    source_judgment_rows = security_by_source_judgment(
        cases, files, findings, config.labels, RULE_SPECS, config.confidence_level
    )
    size_rows, size_thresholds = security_by_size(
        cases, files, findings, RULE_SPECS, config.confidence_level
    )

    overall_rules = _overall(analysis_rows, "rule")
    overall_categories = _overall(analysis_rows, "category")
    validation = {
        "case_count": len(cases),
        "case_rows_unique": len(cases) == len({row["case_id"] for row in cases}),
        "file_count": len(files),
        "finding_count": len(findings),
        "finding_ids_unique": len(findings) == len({row["finding_id"] for row in findings}),
        "rule_finding_total": sum(row["finding_count"] for row in overall_rules),
        "rule_finding_total_matches": sum(row["finding_count"] for row in overall_rules) == len(findings),
        "category_finding_total": sum(row["finding_count"] for row in overall_categories),
        "category_finding_total_matches": sum(row["finding_count"] for row in overall_categories) == len(findings),
        "declared_rule_count": len(RULE_SPECS),
        "zero_finding_rule_count": sum(row["finding_count"] == 0 for row in overall_rules),
        "source_strata": len({row["source"] for row in source_rows}),
        "size_thresholds": size_thresholds,
        "static_findings_truncated": inputs["static_analysis_report.json"].get("truncated_finding_count"),
    }
    required = (
        "case_rows_unique", "finding_ids_unique", "rule_finding_total_matches",
        "category_finding_total_matches",
    )
    if not all(validation[key] for key in required):
        raise RuntimeError(f"Checkpoint 3 validation failed: {validation}")

    config.output_dir.mkdir(parents=True, exist_ok=False)
    table_dir = config.output_dir / "tables"
    table_dir.mkdir()
    write_csv(table_dir / "security_signal_analysis.csv", analysis_rows)
    write_csv(table_dir / "security_signal_by_source.csv", source_rows)
    write_csv(table_dir / "security_signal_by_source_judgment.csv", source_judgment_rows)
    write_csv(table_dir / "security_signal_by_code_size.csv", size_rows)
    write_json(config.output_dir / "security_validation.json", validation)
    figure = create_module_b_figure(config.output_dir, analysis_rows, config.labels)
    report = security_signal_report(
        len(cases), len(files), len(findings), analysis_rows, source_rows,
        size_thresholds, validation,
    )
    (config.output_dir / "security_signal_report.md").write_text(report, encoding="utf-8")

    manifest = {
        "package": {"name": "skilltrustbench-p15", "version": __version__},
        "checkpoint": 3,
        "module": "B_static_security_signal_validation",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_dir": str(config.input_dir),
        "input_hashes": inputs["hashes"],
        "input_schemas": inputs["schemas"],
        "parameters": {
            "confidence_level": config.confidence_level,
            "labels": list(config.labels),
            "ruleset_version": inputs["static_analysis_report.json"].get("ruleset_version"),
            "prevalence_interval": "wilson_score_v1",
            "association": "uncorrected_pearson_chi_square_cramers_v_v1",
            "size_strata": size_thresholds,
        },
        "denominators": {
            "case_prevalence_all": "all cases in the declared stratum",
            "case_prevalence_eligible": "cases with at least one file eligible for the rule matcher",
            "api_loc_rate": "known code_lines among matcher-eligible files",
            "encoding_loc_rate": "not applicable because encoding scans include non-code text",
        },
        "observation_units": {
            "prevalence": "case",
            "finding_count": "static finding",
            "loc_rate": "finding per 1000 eligible code lines",
        },
        "excluded_predictors": [
            "judgment", "risk_labels", "attack_pattern", "vuln_signals",
            "review_metadata",
        ],
    }
    write_json(config.output_dir / "p15_manifest.json", manifest)
    assert_hashes_unchanged(config.input_dir, inputs["hashes"])
    run_log = {
        "status": "completed",
        "checkpoint": 3,
        "argv": argv if argv is not None else sys.argv,
        "working_directory": os.getcwd(),
        "duration_seconds": time.perf_counter() - started,
        "environment": {"python": sys.version, "platform": platform.platform()},
        "counts": {
            "cases": len(cases),
            "files": len(files),
            "findings": len(findings),
            "declared_rules": len(RULE_SPECS),
            "categories": len(overall_categories),
            "analysis_rows": len(analysis_rows),
            "source_rows": len(source_rows),
            "source_judgment_rows": len(source_judgment_rows),
            "size_rows": len(size_rows),
        },
        "figures": [figure],
        "input_artifacts_unchanged": True,
        "later_checkpoints_executed": False,
    }
    write_json(config.output_dir / "p15_run_log.json", run_log)
    return run_log
