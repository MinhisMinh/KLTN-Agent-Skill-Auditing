from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .archive import archive_ground_truth_hash, enumerate_archive, sha256_file, strip_internal_fields
from .config import PipelineConfig
from .duplicates import exact_groups, leakage_clusters, near_root_skill_edges
from .metadata import base_case_row, categorical_tables, load_ground_truth, validate_metadata
from .outputs import create_figures, markdown_report, numeric_summary, write_csv, write_json, write_parquet
from .static_analysis import PYTHON_AST_VERSION, RULESET_VERSION, analyze_records
from .text_features import build_tokenizer


def package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def cache_metadata(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {"path": str(path) if path else None, "status": "not_available"}
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return {
        "path": str(path),
        "status": "observed_uninterpreted",
        "lines": lines,
        "note": "Cache line semantics were not inferred by the pipeline.",
    }


def aggregate_cases(
    case_ids: list[str],
    cases_by_id: dict[str, dict[str, Any]],
    records: list[dict[str, Any]],
    case_fingerprints: dict[str, str],
    clusters: dict[str, dict[str, Any]],
    context_budget: int | None,
) -> list[dict[str, Any]]:
    by_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_case[record["case_id"]].append(record)
    rows: list[dict[str, Any]] = []
    for case_id in case_ids:
        files = by_case.get(case_id, [])
        row = base_case_row(cases_by_id[case_id])
        text_files = [record for record in files if record["is_text"]]
        token_values = [record["token_count"] for record in files if record["token_count"] is not None]
        line_values = [record["total_lines"] for record in files if record["total_lines"] is not None]
        code_values = [record["code_lines"] for record in files if record["code_lines"] is not None]
        root = [record for record in files if record["is_case_root_skill_md"]]
        extensions = {record["extension"] for record in files if record["extension"]}
        total_tokens = sum(token_values) if token_values else None
        row.update(
            n_files=len(files),
            n_text_files=len(text_files),
            n_scripts=sum(record["role"] == "script" for record in files),
            n_languages=len(extensions & {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".sh", ".rb", ".rs", ".go", ".cpp", ".c", ".cs", ".swift"}),
            total_bytes=sum(record["size_bytes"] for record in files),
            total_lines=sum(line_values) if line_values else None,
            total_code_lines=sum(code_values) if code_values else None,
            total_tokens=total_tokens,
            max_directory_depth=max((record["directory_depth"] for record in files), default=None),
            root_skill_md_count=len(root),
            root_skill_md_lines=root[0]["total_lines"] if len(root) == 1 else None,
            root_skill_md_tokens=root[0]["token_count"] if len(root) == 1 else None,
            missing_extracted_files=sum(record["reconciliation_status"] == "missing" for record in files),
            normalized_extracted_paths=sum(record["reconciliation_status"] == "windows_normalized" for record in files),
            case_fingerprint_sha256=case_fingerprints.get(case_id),
            context_budget=context_budget,
            context_budget_exceeded=(total_tokens > context_budget) if total_tokens is not None and context_budget is not None else None,
            **clusters[case_id],
        )
        if any("static_analysis_status" in record for record in files):
            row.update(
                n_python_ast_parsed=sum(record.get("static_analysis_status") == "python_ast_parsed" for record in files),
                n_python_ast_parse_errors=sum(record.get("static_analysis_status") == "python_ast_parse_error" for record in files),
                total_ast_nodes=sum(record["ast_nodes"] for record in files if record.get("ast_nodes") is not None),
                total_cyclomatic_complexity=sum(record["cyclomatic_complexity"] for record in files if record.get("cyclomatic_complexity") is not None),
                max_function_complexity=max((record["max_function_complexity"] for record in files if record.get("max_function_complexity") is not None), default=None),
                sensitive_api_hits=sum(record.get("sensitive_api_hits", 0) for record in files),
                obfuscation_indicator_count=sum(record.get("obfuscation_indicator_count", 0) for record in files),
                static_findings_truncated=sum(record.get("static_findings_truncated", 0) for record in files),
            )
        rows.append(row)
    return rows


def run_pipeline(config: PipelineConfig, argv: list[str] | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    config = config.resolved()
    config.validate()
    config.output_dir.mkdir(parents=True, exist_ok=False)
    (config.output_dir / "tables").mkdir()
    tokenizer, tokenizer_resolved = build_tokenizer(config.tokenizer)

    archive_hash = sha256_file(config.archive_path)
    ground_truth_hash = sha256_file(config.ground_truth_path)
    archive_gt_path, archive_gt_hash = archive_ground_truth_hash(config.archive_path)
    ground_truth = load_ground_truth(config.ground_truth_path)
    cases_by_id, metadata_quality, label_links = validate_metadata(ground_truth)
    records, archive_quality, case_fingerprints = enumerate_archive(
        config.archive_path,
        config.extracted_root,
        tokenizer,
        config.max_text_bytes,
    )
    static_findings: list[dict[str, Any]] = []
    static_quality: dict[str, Any] | None = None
    if config.static_analysis:
        static_findings, static_quality = analyze_records(
            records, config.max_findings_per_rule_per_file
        )
    archive_case_ids = sorted({record["case_id"] for record in records})
    metadata_case_ids = sorted(cases_by_id)
    join_quality = {
        "metadata_ids_missing_from_archive": sorted(set(metadata_case_ids) - set(archive_case_ids)),
        "archive_ids_missing_from_metadata": sorted(set(archive_case_ids) - set(metadata_case_ids)),
    }

    duplicates = exact_groups(records)
    near_edges, near_diagnostics = near_root_skill_edges(
        records, config.near_duplicate_threshold, config.shingle_size
    )
    cluster_rows, cluster_evidence = leakage_clusters(
        metadata_case_ids, cases_by_id, case_fingerprints, records, near_edges
    )
    cluster_by_case = {
        row["case_id"]: {
            "leakage_cluster_id": row["leakage_cluster_id"],
            "leakage_cluster_size": row["cluster_size"],
        }
        for row in cluster_rows
    }
    case_rows = aggregate_cases(
        metadata_case_ids,
        cases_by_id,
        records,
        case_fingerprints,
        cluster_by_case,
        config.context_budget,
    )
    file_rows = strip_internal_fields(records)

    quality = {
        "archive": archive_quality,
        "metadata": metadata_quality,
        "joins": join_quality,
        "near_duplicates": near_diagnostics,
        "reconciliation": {
            "case_file_rows": len(file_rows),
            "sum_case_n_files": sum(row["n_files"] for row in case_rows),
            "matches": len(file_rows) == sum(row["n_files"] for row in case_rows),
        },
    }
    if static_quality is not None:
        quality["static_analysis"] = static_quality
    generated_at = datetime.now(timezone.utc).isoformat()
    metadata_block = ground_truth.get("metadata", {})
    manifest = {
        "pipeline": {"name": "skilltrustbench-eda", "version": __version__},
        "generated_at_utc": generated_at,
        "inputs": {
            "archive_path": str(config.archive_path),
            "archive_size_bytes": config.archive_path.stat().st_size,
            "archive_sha256": archive_hash,
            "ground_truth_path": str(config.ground_truth_path),
            "ground_truth_sha256": ground_truth_hash,
            "archive_ground_truth_path": archive_gt_path,
            "archive_ground_truth_sha256": archive_gt_hash,
            "archive_and_local_ground_truth_match": archive_gt_hash == ground_truth_hash,
            "extracted_root": str(config.extracted_root) if config.extracted_root else None,
            "cache_metadata": cache_metadata(config.cache_metadata_path),
            "license_status": "unresolved_no_local_license_supplied",
            "dataset_version_observed": metadata_block.get("version") if isinstance(metadata_block, dict) else None,
        },
        "parameters": {
            "tokenizer_requested": config.tokenizer,
            "tokenizer_resolved": tokenizer_resolved,
            "context_budget": config.context_budget,
            "max_text_bytes": config.max_text_bytes,
            "near_duplicate_threshold": config.near_duplicate_threshold,
            "shingle_size": config.shingle_size,
            "seed": config.seed,
            "static_analysis": config.static_analysis,
            "static_ruleset_version": RULESET_VERSION if config.static_analysis else None,
            "python_ast_version": PYTHON_AST_VERSION if config.static_analysis else None,
            "max_findings_per_rule_per_file": config.max_findings_per_rule_per_file,
        },
        "environment": {
            "platform": platform.platform(),
            "python": sys.version,
            "pyarrow": package_version("pyarrow"),
            "matplotlib": package_version("matplotlib"),
            "tiktoken": package_version("tiktoken"),
        },
    }

    write_json(config.output_dir / "dataset_manifest.json", manifest)
    write_json(config.output_dir / "data_quality_report.json", quality)
    write_parquet(config.output_dir / "file_features.parquet", file_rows)
    write_parquet(config.output_dir / "case_features.parquet", case_rows)
    write_parquet(config.output_dir / "case_label_links.parquet", label_links)
    write_parquet(config.output_dir / "exact_duplicate_files.parquet", duplicates)
    write_parquet(config.output_dir / "near_duplicate_root_skills.parquet", near_edges)
    write_parquet(config.output_dir / "leakage_clusters.parquet", cluster_rows)
    write_json(config.output_dir / "leakage_cluster_evidence.json", cluster_evidence)
    if config.static_analysis:
        for finding in static_findings:
            case = cases_by_id[finding["case_id"]]
            finding["judgment"] = case.get("judgment")
            finding["source"] = case.get("source")
            finding["base_category"] = case.get("base_category")
        write_parquet(config.output_dir / "security_features.parquet", static_findings)
        write_json(config.output_dir / "static_analysis_report.json", static_quality)

    tables = categorical_tables(list(cases_by_id.values()))
    case_numeric_fields = [
        "n_files", "total_bytes", "total_lines", "total_code_lines", "total_tokens",
        "root_skill_md_lines", "root_skill_md_tokens",
    ]
    file_numeric_fields = ["size_bytes", "total_lines", "code_lines", "comment_lines", "token_count"]
    if config.static_analysis:
        case_numeric_fields.extend(
            [
                "n_python_ast_parsed", "n_python_ast_parse_errors", "total_ast_nodes",
                "total_cyclomatic_complexity", "max_function_complexity",
                "sensitive_api_hits", "obfuscation_indicator_count", "static_findings_truncated",
            ]
        )
        file_numeric_fields.extend(
            [
                "ast_nodes", "ast_max_depth", "function_count", "class_count", "import_count",
                "cyclomatic_complexity", "max_function_complexity", "sensitive_api_hits",
                "obfuscation_indicator_count", "static_findings_truncated",
            ]
        )
    tables["case_numeric_summary"] = numeric_summary(case_rows, case_numeric_fields)
    tables["file_numeric_summary"] = numeric_summary(file_rows, file_numeric_fields)
    tables["extension_distribution"] = [
        {"extension": extension, "file_count": count}
        for extension, count in sorted(Counter(row["extension"] or "[no extension]" for row in file_rows).items())
    ]
    tables["metadata_schema"] = [
        {"field": field, **details} for field, details in metadata_quality["schema"].items()
    ]
    if config.static_analysis:
        risk_by_source = Counter()
        risk_by_judgment = Counter()
        for link in label_links:
            if link["label_type"] != "risk_labels":
                continue
            case = cases_by_id[link["case_id"]]
            risk_by_source[(case.get("source"), link["label"])] += 1
            risk_by_judgment[(case.get("judgment"), link["label"])] += 1
        tables["risk_label_by_source"] = [
            {"source": source, "risk_label": label, "case_label_memberships": count}
            for (source, label), count in sorted(risk_by_source.items())
        ]
        tables["risk_label_by_judgment"] = [
            {"judgment": judgment, "risk_label": label, "case_label_memberships": count}
            for (judgment, label), count in sorted(risk_by_judgment.items())
        ]
        finding_rule_counts = Counter(
            (finding["rule_id"], finding["category"]) for finding in static_findings
        )
        tables["static_rule_distribution"] = [
            {"rule_id": rule_id, "category": category, "finding_count": count}
            for (rule_id, category), count in sorted(finding_rule_counts.items())
        ]
        by_judgment = Counter(
            (finding["judgment"], finding["category"]) for finding in static_findings
        )
        tables["static_category_by_judgment"] = [
            {"judgment": judgment, "category": category, "finding_count": count}
            for (judgment, category), count in sorted(by_judgment.items())
        ]
        by_source = Counter(
            (finding["source"], finding["category"]) for finding in static_findings
        )
        tables["static_category_by_source"] = [
            {"source": source, "category": category, "finding_count": count}
            for (source, category), count in sorted(by_source.items())
        ]
        parse_by_judgment = Counter()
        for row in file_rows:
            if row.get("extension") == ".py":
                judgment = cases_by_id[row["case_id"]].get("judgment")
                parse_by_judgment[(judgment, row.get("static_analysis_status"))] += 1
        tables["python_ast_status_by_judgment"] = [
            {"judgment": judgment, "ast_status": status, "file_count": count}
            for (judgment, status), count in sorted(parse_by_judgment.items())
        ]
    for name, rows in tables.items():
        write_csv(config.output_dir / "tables" / f"{name}.csv", rows)

    figures = create_figures(config.output_dir, case_rows)
    report = markdown_report(manifest, quality, case_rows, file_rows, duplicates, static_quality)
    (config.output_dir / "eda_report.md").write_text(report, encoding="utf-8")
    duration = time.perf_counter() - started
    run_log = {
        "status": "completed",
        "generated_at_utc": generated_at,
        "duration_seconds": duration,
        "argv": argv if argv is not None else sys.argv,
        "working_directory": os.getcwd(),
        "counts": {
            "file_rows": len(file_rows),
            "case_rows": len(case_rows),
            "label_link_rows": len(label_links),
            "exact_duplicate_groups": len(duplicates),
            "near_duplicate_edges": len(near_edges),
            "security_findings": len(static_findings),
        },
        "figures": figures,
        "warnings": [
            "License remains unresolved."
        ] + (["Local ground truth differs from the archive copy."] if archive_gt_hash != ground_truth_hash else []),
    }
    write_json(config.output_dir / "run_log.json", run_log)
    return run_log
