from __future__ import annotations

import os
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from eda.outputs import write_json

from . import __version__
from .config import P15Config
from .integration import build_eda_insights, build_readiness_report, read_json, verified_copy
from .io import assert_hashes_unchanged, load_inputs, sha256_file


COPY_MAP: tuple[tuple[int, str, str], ...] = (
    (2, "dataset_bias_report.md", "dataset_bias_report.md"),
    (2, "split_validation.json", "split_validation.json"),
    (2, "tables/source_label_analysis.csv", "tables/source_label_analysis.csv"),
    (2, "tables/source_association_statistics.csv", "tables/source_association_statistics.csv"),
    (2, "tables/source_only_baseline_metrics.csv", "tables/source_only_baseline_metrics.csv"),
    (2, "tables/duplicate_cluster_summary.csv", "tables/duplicate_cluster_summary.csv"),
    (2, "tables/mixed_label_clusters.csv", "tables/mixed_label_clusters.csv"),
    (2, "tables/split_manifest.csv", "tables/split_manifest.csv"),
    (2, "figures/source_judgment_heatmap.png", "figures/source_judgment_heatmap.png"),
    (2, "figures/duplicate_cluster_sizes.png", "figures/duplicate_cluster_sizes.png"),
    (3, "security_signal_report.md", "security_signal_report.md"),
    (3, "security_validation.json", "security_validation.json"),
    (3, "tables/security_signal_analysis.csv", "tables/security_signal_analysis.csv"),
    (3, "tables/security_signal_by_source.csv", "tables/security_signal_by_source.csv"),
    (3, "tables/security_signal_by_source_judgment.csv", "tables/security_signal_by_source_judgment.csv"),
    (3, "tables/security_signal_by_code_size.csv", "tables/security_signal_by_code_size.csv"),
    (3, "figures/security_prevalence_by_judgment.png", "figures/security_prevalence_by_judgment.png"),
    (4, "context_coverage_label_report.md", "context_coverage_label_report.md"),
    (4, "context_label_validation.json", "context_label_validation.json"),
    (4, "tables/context_budget_analysis.csv", "tables/context_budget_analysis.csv"),
    (4, "tables/context_distribution.csv", "tables/context_distribution.csv"),
    (4, "tables/parser_coverage.csv", "tables/parser_coverage.csv"),
    (4, "tables/label_quality.csv", "tables/label_quality.csv"),
    (4, "tables/risk_label_cooccurrence.csv", "tables/risk_label_cooccurrence.csv"),
    (4, "figures/token_distribution_by_judgment.png", "figures/token_distribution_by_judgment.png"),
    (4, "figures/risk_label_cooccurrence.png", "figures/risk_label_cooccurrence.png"),
)


REQUIRED_FINAL = (
    "dataset_bias_report.md", "eda_insights.md", "benchmark_readiness_report.md",
    "p15_manifest.json", "p15_run_log.json",
    "tables/source_label_analysis.csv", "tables/duplicate_cluster_summary.csv",
    "tables/mixed_label_clusters.csv", "tables/security_signal_analysis.csv",
    "tables/context_budget_analysis.csv", "tables/parser_coverage.csv",
    "tables/label_quality.csv", "tables/split_manifest.csv",
    "figures/source_judgment_heatmap.png", "figures/token_distribution_by_judgment.png",
    "figures/security_prevalence_by_judgment.png", "figures/duplicate_cluster_sizes.png",
    "figures/risk_label_cooccurrence.png",
)


def _checkpoint_dirs(config: P15Config) -> dict[int, Path]:
    directories = {
        2: config.checkpoint2_dir,
        3: config.checkpoint3_dir,
        4: config.checkpoint4_dir,
    }
    missing = [str(number) for number, path in directories.items() if path is None or not path.is_dir()]
    if missing:
        raise ValueError(f"Missing Checkpoint 5 source directories: {', '.join(missing)}")
    return {number: path for number, path in directories.items() if path is not None}


def run_checkpoint5(config: P15Config, argv: list[str] | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    config = config.resolved()
    config.validate_paths()
    directories = _checkpoint_dirs(config)
    inputs = load_inputs(config.input_dir, config.labels)
    checkpoint_manifests: dict[int, dict[str, Any]] = {}
    checkpoint_logs: dict[int, dict[str, Any]] = {}
    for number, directory in directories.items():
        manifest_path = directory / "p15_manifest.json"
        log_path = directory / "p15_run_log.json"
        if not manifest_path.is_file() or not log_path.is_file():
            raise ValueError(f"Checkpoint {number} lacks a manifest or run log")
        checkpoint_manifests[number] = read_json(manifest_path)
        checkpoint_logs[number] = read_json(log_path)
        if checkpoint_manifests[number].get("checkpoint") != number:
            raise ValueError(f"Checkpoint directory {number} has the wrong manifest checkpoint")
        if checkpoint_logs[number].get("status") != "completed":
            raise ValueError(f"Checkpoint {number} run log is not completed")
        if checkpoint_manifests[number].get("input_hashes") != inputs["hashes"]:
            raise ValueError(f"Checkpoint {number} does not reference the current P1 input hashes")

    source_hashes: dict[str, str] = {}
    for checkpoint, source_relative, _ in COPY_MAP:
        source = directories[checkpoint] / source_relative
        if not source.is_file():
            raise ValueError(f"Missing integration source: {source}")
        source_hashes[f"checkpoint{checkpoint}/{source_relative}"] = sha256_file(source)
    for checkpoint, directory in directories.items():
        for name in ("p15_manifest.json", "p15_run_log.json"):
            source_hashes[f"checkpoint{checkpoint}/{name}"] = sha256_file(directory / name)

    insights = build_eda_insights(directories[2], directories[3], directories[4])
    readiness = build_readiness_report(
        directories[2], directories[3], directories[4], inputs["dataset_manifest.json"]
    )

    config.output_dir.mkdir(parents=True, exist_ok=False)
    copied: list[dict[str, Any]] = []
    for checkpoint, source_relative, destination_relative in COPY_MAP:
        key = f"checkpoint{checkpoint}/{source_relative}"
        copied.append(
            verified_copy(
                directories[checkpoint] / source_relative,
                config.output_dir / destination_relative,
                source_hashes[key],
            )
        )
    for checkpoint, directory in directories.items():
        for name in ("p15_manifest.json", "p15_run_log.json"):
            key = f"checkpoint{checkpoint}/{name}"
            copied.append(
                verified_copy(
                    directory / name,
                    config.output_dir / "provenance" / f"checkpoint{checkpoint}_{name}",
                    source_hashes[key],
                )
            )

    (config.output_dir / "eda_insights.md").write_text(insights, encoding="utf-8")
    (config.output_dir / "benchmark_readiness_report.md").write_text(readiness, encoding="utf-8")
    artifact_index = {
        "copy_policy": "byte_identical_hash_verified_copy",
        "source_checkpoints": {str(number): str(path) for number, path in directories.items()},
        "copied_artifacts": copied,
    }
    write_json(config.output_dir / "artifact_index.json", artifact_index)

    missing_final = [name for name in REQUIRED_FINAL if not (config.output_dir / name).is_file() and name not in {"p15_manifest.json", "p15_run_log.json"}]
    validation = {
        "source_checkpoint_statuses": {str(number): checkpoint_logs[number]["status"] for number in directories},
        "source_checkpoint_input_hashes_match": True,
        "copied_artifact_count": len(copied),
        "copied_hashes_verified": all(Path(row["destination"]).is_file() and sha256_file(Path(row["destination"])) == row["sha256"] for row in copied),
        "required_final_artifacts_declared": len(REQUIRED_FINAL),
        "missing_required_before_manifest_and_log": missing_final,
        "checkpoint4_source": str(directories[4]),
        "partial_checkpoint4_v1_excluded": True,
        "all_required_non_manifest_log_artifacts_present": not missing_final,
    }
    if missing_final or not validation["copied_hashes_verified"]:
        raise RuntimeError(f"Checkpoint 5 integration validation failed: {validation}")
    write_json(config.output_dir / "integration_validation.json", validation)

    output_hashes = {
        str(path.relative_to(config.output_dir)).replace("\\", "/"): sha256_file(path)
        for path in sorted(config.output_dir.rglob("*")) if path.is_file()
    }
    manifest = {
        "package": {"name": "skilltrustbench-p15", "version": __version__},
        "checkpoint": 5,
        "module": "P1.5_integration",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_dir": str(config.input_dir),
        "input_hashes": inputs["hashes"],
        "source_checkpoint_dirs": {str(number): str(path) for number, path in directories.items()},
        "source_checkpoint_manifest_hashes": {
            str(number): source_hashes[f"checkpoint{number}/p15_manifest.json"] for number in directories
        },
        "integrated_output_hashes_before_manifest_and_log": output_hashes,
        "required_outputs": list(REQUIRED_FINAL),
        "interpretation_boundary": "descriptive_readiness_not_detector_performance_or_verified_behavior",
    }
    write_json(config.output_dir / "p15_manifest.json", manifest)
    assert_hashes_unchanged(config.input_dir, inputs["hashes"])
    for key, expected in source_hashes.items():
        checkpoint_text, relative = key.split("/", 1)
        checkpoint = int(checkpoint_text.removeprefix("checkpoint"))
        if sha256_file(directories[checkpoint] / relative) != expected:
            raise RuntimeError(f"Checkpoint source changed during integration: {key}")

    run_log = {
        "status": "completed",
        "checkpoint": 5,
        "argv": argv if argv is not None else sys.argv,
        "working_directory": os.getcwd(),
        "duration_seconds": time.perf_counter() - started,
        "environment": {"python": sys.version, "platform": platform.platform()},
        "counts": {
            "copied_artifacts": len(copied),
            "integrated_files_before_run_log": sum(path.is_file() for path in config.output_dir.rglob("*")),
            "required_outputs": len(REQUIRED_FINAL),
        },
        "input_artifacts_unchanged": True,
        "source_checkpoint_artifacts_unchanged": True,
        "all_checkpoints_executed": True,
    }
    write_json(config.output_dir / "p15_run_log.json", run_log)
    return run_log
