"""Build and validate RSA MG2A operation-candidate statistics.

RSA package sources are treated as inert bytes.  This module only invokes the
existing Python AST and Tree-sitter parsers/catalogs; it never imports or runs
code from a package.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import pyarrow as pa
import pyarrow.parquet as pq

from auditor.graph.contracts import versioned_stable_id
from auditor.graph.mg1_language_registry import LanguageRegistry
from auditor.graph.mg2_operations import extract_operations_from_source
from auditor.graph.mg2a_multilang_catalog import classify_javascript, classify_shell
from auditor.graph.mg2a_multilang_resolution import JavaScriptBindingIndex
from auditor.graph.rsa_adapter import _ast_id, validate_mg1_rsa


SCHEMA_VERSION = "rsa_mg2a_operations_v1"
TOOL_VERSION = "0.1.0"
OPERATION_TYPES = (
    "ENV_READ", "FILE_READ", "FILE_WRITE", "PROCESS_EXEC",
    "NETWORK_SEND", "NETWORK_RECEIVE", "DYNAMIC_EXEC",
)
ANALYSIS_STATUSES = {
    "STATICALLY_RESOLVED", "APPROXIMATE_CATEGORY", "POSSIBLE_BUT_UNRESOLVED"
}
TARGET_LANGUAGES = {"python", "shell", "javascript", "typescript"}

OPERATION_SCHEMA = pa.schema(
    [
        pa.field("operation_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("language", pa.string(), nullable=False),
        pa.field("operation_type", pa.string(), nullable=False),
        pa.field("catalog_rule_id", pa.string(), nullable=False),
        pa.field("catalog_version", pa.string(), nullable=False),
        pa.field("callee_symbol", pa.string()),
        pa.field("resolved_api_symbol", pa.string()),
        pa.field("resolution_status", pa.string(), nullable=False),
        pa.field("analysis_status", pa.string(), nullable=False),
        pa.field("source_ast_entity_id", pa.string(), nullable=False),
        pa.field("callsite_id", pa.string(), nullable=False),
        pa.field("line_start", pa.int64(), nullable=False),
        pa.field("line_end", pa.int64(), nullable=False),
        pa.field("column_start", pa.int64()),
        pa.field("column_end", pa.int64()),
        pa.field("evidence_ref", pa.string(), nullable=False),
        pa.field("uncertainty_flags", pa.list_(pa.string()), nullable=False),
        pa.field("source_extractor", pa.string(), nullable=False),
    ]
)

FILE_COLUMNS = (
    "case_id", "relative_path", "language", "parse_status", "analysis_coverage_status",
    "ast_entity_count", "callsite_count", *OPERATION_TYPES, "OTHER_OPERATIONS",
    "total_operation_candidates", "statically_resolved_count", "approximate_count",
    "unresolved_count",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_csv(path: Path, rows: list[dict[str, Any]], columns: Sequence[str]) -> None:
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns))
        writer.writeheader()
        writer.writerows(rows)


def write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def new_output(path: Path, *protected: Path) -> Path:
    output = path.expanduser().resolve()
    if output.exists():
        raise FileExistsError(f"refusing to overwrite output: {output}")
    for item in protected:
        root = item.expanduser().resolve()
        if output == root or root in output.parents:
            raise ValueError(f"output must not be inside protected input: {root}")
    output.mkdir(parents=True)
    return output


def _operation_id(row: dict[str, Any]) -> str:
    return versioned_stable_id(
        SCHEMA_VERSION,
        "operation",
        case_id=row["case_id"],
        relative_path=row["relative_path"],
        callsite_id=row["callsite_id"],
        operation_type=row["operation_type"],
        catalog_rule_id=row["catalog_rule_id"],
        resolved_api_symbol=row.get("resolved_api_symbol"),
    )


def _coverage_status(parse_status: str, language: str | None, operation_count: int) -> str:
    if parse_status == "partial" or parse_status.endswith("_limit_exceeded"):
        return "partially_analyzed"
    if parse_status in {"parse_error", "time_budget_exceeded", "parser_unavailable"}:
        return "parse_error"
    if language not in TARGET_LANGUAGES or parse_status in {
        "unsupported", "excluded_evaluation_metadata", "source_size_limit",
        "symlink_rejected", "path_rejected", "hash_mismatch",
    }:
        return "unsupported"
    return "analyzed_with_candidates" if operation_count else "analyzed_with_no_candidate"


def _python_rows(
    *,
    case_id: str,
    relative_path: str,
    file_sha256: str,
    text: str,
    callsites: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_span = {
        (
            int(row["line_start"]), int(row["line_end"]), int(row["column_start"]),
            int(row["column_end"]) if row["column_end"] is not None else None,
        ): str(row["ast_entity_id"])
        for row in callsites
    }
    by_ast = {str(row["ast_entity_id"]): row for row in callsites}
    extracted, _ = extract_operations_from_source(
        case_id=case_id,
        relative_path=relative_path,
        file_sha256=file_sha256,
        text=text,
        call_ids=by_span,
    )
    output: list[dict[str, Any]] = []
    for source in extracted:
        callsite = by_ast[str(source["ast_entity_id"])]
        symbol = str(source.get("resolved_api_symbol") or source.get("callee_symbol") or "unresolved")
        row = {
            "case_id": case_id,
            "relative_path": relative_path,
            "language": "python",
            "operation_type": source["operation_type"],
            "catalog_rule_id": f"PYTHON_V1::{symbol}",
            "catalog_version": source["catalog_version"],
            "callee_symbol": source.get("callee_symbol"),
            "resolved_api_symbol": source.get("resolved_api_symbol"),
            "resolution_status": source["resolution_status"],
            "analysis_status": source["analysis_status"],
            "source_ast_entity_id": source["ast_entity_id"],
            "callsite_id": callsite["callsite_id"],
            "line_start": callsite["line_start"],
            "line_end": callsite["line_end"],
            "column_start": callsite["column_start"],
            "column_end": callsite["column_end"],
            "evidence_ref": callsite["evidence_ref"],
            "uncertainty_flags": [],
            "source_extractor": "mg2_operations.extract_operations_from_source",
        }
        row["operation_id"] = _operation_id(row)
        output.append(row)
    return output


def _multilang_rows(
    *,
    case_id: str,
    relative_path: str,
    file_sha256: str,
    data: bytes,
    parser: Any,
    callsites: list[dict[str, Any]],
    expected_ast_ids: set[str],
) -> list[dict[str, Any]]:
    parsed = parser.parse(data, max_entities=10_000, max_depth=512, max_parse_millis=5_000)
    if not parsed.is_structurally_available:
        return []
    attributes: dict[str, dict[str, Any]] = {}
    parents: dict[str, str] = {}
    entities_by_id: dict[str, Any] = {}
    ids: list[str] = []
    for ordinal, entity in enumerate(parsed.entities):
        entity_id = _ast_id(case_id, relative_path, file_sha256, parser.parser_name, ordinal, entity)
        ids.append(entity_id)
        entities_by_id[entity_id] = entity
        attributes[entity_id] = {
            "language_id": parser.language_id,
            "parser_name": parser.parser_name,
            "normalized_kind": entity.normalized_kind.value,
            "syntactic_symbol": entity.syntactic_symbol,
            **entity.details,
        }
        if entity.parent_index is not None:
            parents[entity_id] = ids[int(entity.parent_index)]
    missing = {str(row["ast_entity_id"]) for row in callsites} - set(attributes)
    if missing:
        raise ValueError(f"reparsed callsite identity mismatch in {case_id}/{relative_path}: {sorted(missing)[:3]}")
    if not set(attributes) <= expected_ast_ids:
        raise ValueError(f"reparsed AST identity mismatch in {case_id}/{relative_path}")

    js_index = JavaScriptBindingIndex(attributes, parents)
    shell_functions = {
        str(entity.syntactic_symbol).casefold()
        for entity in parsed.entities
        if entity.normalized_kind.value == "FUNCTION" and entity.syntactic_symbol
    }
    output: list[dict[str, Any]] = []
    for callsite in callsites:
        entity_id = str(callsite["ast_entity_id"])
        if parser.language_id == "shell":
            decisions = classify_shell(callsite, attributes[entity_id], shell_functions)
        else:
            decisions = classify_javascript(callsite, js_index)
        for decision in decisions:
            row = {
                "case_id": case_id,
                "relative_path": relative_path,
                "language": parser.language_id,
                "operation_type": decision.operation_type,
                "catalog_rule_id": decision.rule_id,
                "catalog_version": "mg2a_multilang_catalog_v2",
                "callee_symbol": callsite.get("syntactic_symbol"),
                "resolved_api_symbol": decision.resolved_api_symbol,
                "resolution_status": decision.resolution_status.value,
                "analysis_status": decision.analysis_status.value,
                "source_ast_entity_id": entity_id,
                "callsite_id": callsite["callsite_id"],
                "line_start": callsite["line_start"],
                "line_end": callsite["line_end"],
                "column_start": callsite["column_start"],
                "column_end": callsite["column_end"],
                "evidence_ref": callsite["evidence_ref"],
                "uncertainty_flags": list(decision.uncertainty_flags),
                "source_extractor": "mg2a_multilang_catalog",
            }
            row["operation_id"] = _operation_id(row)
            output.append(row)
    return output


def _status_counts(rows: list[dict[str, Any]]) -> tuple[int, int, int]:
    return (
        sum(row["analysis_status"] == "STATICALLY_RESOLVED" for row in rows),
        sum(row["analysis_status"] == "APPROXIMATE_CATEGORY" for row in rows),
        sum(row["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in rows),
    )


def build_statistics(
    *, inventory_dir: Path, mg1_dir: Path, output_dir: Path,
    max_source_bytes: int = 16_777_216,
) -> dict[str, Any]:
    started = time.perf_counter()
    inventory_dir = inventory_dir.expanduser().resolve()
    mg1_dir = mg1_dir.expanduser().resolve()
    inventory_manifest = json.loads((inventory_dir / "inventory_manifest.json").read_text(encoding="utf-8"))
    dataset_root = Path(str(inventory_manifest["dataset_root"])).expanduser().resolve()
    output = new_output(output_dir, inventory_dir, mg1_dir, dataset_root)
    mg1_validation = validate_mg1_rsa(mg1_dir, inventory_dir)
    if mg1_validation["status"] != "valid":
        raise ValueError("MG1 RSA input is not valid")
    mg1_manifest = json.loads((mg1_dir / "manifest.json").read_text(encoding="utf-8"))
    if mg1_manifest.get("mode") != "extended":
        raise ValueError("MG2A RSA requires MG1 Extended")

    inventory = pq.read_table(inventory_dir / "files.parquet").to_pylist()
    evaluation = pq.read_table(inventory_dir / "evaluation_metadata.parquet").to_pylist()
    coverage = pq.read_table(mg1_dir / "file_coverage.parquet").to_pylist()
    ast_rows = pq.read_table(mg1_dir / "ast_entities.parquet").to_pylist()
    callsites = pq.read_table(mg1_dir / "callsites.parquet").to_pylist()
    inventory_by_key = {(str(r["case_id"]), str(r["relative_path"])): r for r in inventory}
    coverage_by_key = {(str(r["case_id"]), str(r["relative_path"])): r for r in coverage}
    ast_ids = {str(row["ast_entity_id"]) for row in ast_rows}
    calls_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in callsites:
        calls_by_file[(str(row["case_id"]), str(row["relative_path"]))].append(row)

    registry = LanguageRegistry()
    operations: list[dict[str, Any]] = []
    extraction_errors: list[dict[str, str]] = []
    for key in sorted(inventory_by_key):
        item = inventory_by_key[key]
        source_coverage = coverage_by_key[key]
        language = source_coverage.get("language_id")
        if language not in TARGET_LANGUAGES or source_coverage["parse_status"] not in {
            "parsed", "partial", "parsed_entity_limit_exceeded", "parsed_depth_limit_exceeded"
        }:
            continue
        path = (dataset_root / str(item["dataset_relative_path"])).resolve()
        if path.is_symlink() or not path.is_file() or dataset_root not in path.parents:
            raise ValueError(f"source isolation failure: {key}")
        if path.stat().st_size > max_source_bytes:
            extraction_errors.append({"case_id": key[0], "relative_path": key[1], "error": "source_size_limit"})
            continue
        if sha256_file(path) != str(item["file_sha256"]):
            raise ValueError(f"source hash mismatch: {key}")
        data = path.read_bytes()
        selection = registry.select(str(item["extension"]), data[:512])
        if selection is None or selection.parser.language_id != language:
            raise ValueError(f"parser selection mismatch: {key}")
        try:
            if language == "python":
                file_rows = _python_rows(
                    case_id=key[0], relative_path=key[1], file_sha256=str(item["file_sha256"]),
                    text=data.decode("utf-8"), callsites=calls_by_file[key],
                )
            elif language in {"shell", "javascript", "typescript"}:
                file_rows = _multilang_rows(
                    case_id=key[0], relative_path=key[1], file_sha256=str(item["file_sha256"]),
                    data=data, parser=selection.parser, callsites=calls_by_file[key],
                    expected_ast_ids=ast_ids,
                )
            else:
                file_rows = []
            operations.extend(file_rows)
        except (UnicodeDecodeError, SyntaxError, ValueError, MemoryError, RecursionError) as exc:
            raise ValueError(f"MG2A extraction failed for {key}: {type(exc).__name__}: {exc}") from exc

    operations.sort(key=lambda row: (
        row["case_id"], row["relative_path"], row["line_start"],
        -1 if row["column_start"] is None else row["column_start"],
        row["operation_type"], row["operation_id"],
    ))
    pq.write_table(pa.Table.from_pylist(operations, schema=OPERATION_SCHEMA), output / "rsa_mg2a_operation_candidates.parquet", compression="zstd")

    ops_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in operations:
        ops_by_file[(row["case_id"], row["relative_path"])].append(row)
    file_rows: list[dict[str, Any]] = []
    for key in sorted(inventory_by_key):
        source = coverage_by_key[key]
        rows = ops_by_file[key]
        resolved, approximate, unresolved = _status_counts(rows)
        counts = Counter(str(row["operation_type"]) for row in rows)
        language = str(source.get("language_id") or "unsupported")
        file_rows.append({
            "case_id": key[0], "relative_path": key[1], "language": language,
            "parse_status": source["parse_status"],
            "analysis_coverage_status": _coverage_status(str(source["parse_status"]), source.get("language_id"), len(rows)),
            "ast_entity_count": source["entity_count"], "callsite_count": source["callsite_count"],
            **{name: counts[name] for name in OPERATION_TYPES},
            "OTHER_OPERATIONS": sum(count for name, count in counts.items() if name not in OPERATION_TYPES),
            "total_operation_candidates": len(rows), "statically_resolved_count": resolved,
            "approximate_count": approximate, "unresolved_count": unresolved,
        })
    write_csv(output / "rsa_mg2a_operations_by_file.csv", file_rows, FILE_COLUMNS)

    skill_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in operations:
        skill_groups[str(row["case_id"])].append(row)
    skill_rows = []
    all_cases = sorted(str(row["case_id"]) for row in evaluation)
    file_count_by_case = Counter(str(row["case_id"]) for row in inventory)
    for case_id in all_cases:
        rows = skill_groups[case_id]
        counts = Counter(str(row["operation_type"]) for row in rows)
        resolved, approximate, unresolved = _status_counts(rows)
        skill_rows.append({
            "case_id": case_id, "file_count": file_count_by_case[case_id],
            "files_with_operations": len({row["relative_path"] for row in rows}),
            **{name: counts[name] for name in OPERATION_TYPES},
            "OTHER_OPERATIONS": sum(value for name, value in counts.items() if name not in OPERATION_TYPES),
            "total_operation_candidates": len(rows), "statically_resolved_count": resolved,
            "approximate_count": approximate, "unresolved_count": unresolved,
        })
    skill_columns = ("case_id", "file_count", "files_with_operations", *OPERATION_TYPES, "OTHER_OPERATIONS", "total_operation_candidates", "statically_resolved_count", "approximate_count", "unresolved_count")
    write_csv(output / "rsa_mg2a_operations_by_skill.csv", skill_rows, skill_columns)

    language_rows = []
    for language in sorted({row["language"] for row in file_rows}):
        rows = [row for row in operations if row["language"] == language]
        files = [row for row in file_rows if row["language"] == language]
        resolved, approximate, unresolved = _status_counts(rows)
        language_rows.append({
            "language": language, "file_count": len(files),
            "analyzed_file_count": sum(row["analysis_coverage_status"].startswith("analyzed_") for row in files),
            "files_with_operations": len({(row["case_id"], row["relative_path"]) for row in rows}),
            "skills_with_operations": len({row["case_id"] for row in rows}),
            "total_operation_candidates": len(rows), "statically_resolved_count": resolved,
            "approximate_count": approximate, "unresolved_count": unresolved,
        })
    language_columns = ("language", "file_count", "analyzed_file_count", "files_with_operations", "skills_with_operations", "total_operation_candidates", "statically_resolved_count", "approximate_count", "unresolved_count")
    write_csv(output / "rsa_mg2a_operations_by_language.csv", language_rows, language_columns)

    operation_rows = []
    for operation_type in sorted(set(OPERATION_TYPES) | {str(row["operation_type"]) for row in operations}):
        rows = [row for row in operations if row["operation_type"] == operation_type]
        resolved, approximate, unresolved = _status_counts(rows)
        operation_rows.append({
            "operation_type": operation_type, "total_candidates": len(rows),
            "file_count": len({(row["case_id"], row["relative_path"]) for row in rows}),
            "skill_count": len({row["case_id"] for row in rows}),
            "statically_resolved_count": resolved, "approximate_count": approximate,
            "unresolved_count": unresolved,
        })
    operation_columns = ("operation_type", "total_candidates", "file_count", "skill_count", "statically_resolved_count", "approximate_count", "unresolved_count")
    write_csv(output / "rsa_mg2a_operations_by_operation.csv", operation_rows, operation_columns)

    def distribution(name: str, keys: Sequence[str]) -> None:
        counter = Counter(tuple(str(row[key]) for key in keys) for row in operations)
        rows = [{**dict(zip(keys, values)), "count": count} for values, count in sorted(counter.items())]
        write_csv(output / name, rows, (*keys, "count"))

    distribution("rsa_mg2a_operation_language_distribution.csv", ("operation_type", "language"))
    distribution("rsa_mg2a_catalog_rule_distribution.csv", ("catalog_rule_id", "catalog_version", "language", "operation_type"))
    distribution("rsa_mg2a_status_distribution.csv", ("operation_type", "resolution_status", "analysis_status"))

    labels = {str(row["case_id"]): str(row["dataset_class"]) for row in evaluation}
    label_rows = []
    for label in sorted(set(labels.values())):
        cases = {case for case, value in labels.items() if value == label}
        rows = [row for row in operations if row["case_id"] in cases]
        for operation_type in OPERATION_TYPES:
            selected = [row for row in rows if row["operation_type"] == operation_type]
            label_rows.append({
                "dataset_class": label, "operation_type": operation_type,
                "skill_denominator": len(cases), "total_candidates": len(selected),
                "skills_with_candidate": len({row["case_id"] for row in selected}),
                "files_with_candidate": len({(row["case_id"], row["relative_path"]) for row in selected}),
            })
    write_csv(output / "rsa_mg2a_label_descriptive_eda.csv", label_rows, ("dataset_class", "operation_type", "skill_denominator", "total_candidates", "skills_with_candidate", "files_with_candidate"))

    coverage_counts = Counter(row["analysis_coverage_status"] for row in file_rows)
    type_counts = Counter(row["operation_type"] for row in operations)
    shell_expansions = [row for row in operations if row["catalog_rule_id"] == "SHELL_VARIABLE_EXPANSION"]
    report = [
        "# RSA Full MG2A Security Operation Statistics", "",
        "Status: **OBSERVED** for the input hashes recorded in `rsa_mg2a_manifest.json`.", "",
        "Operation rows are static candidates, not confirmed execution, maliciousness, successful transfer, or dataflow.", "",
        "## Corpus and coverage", "",
        f"- Skills: {len(all_cases)}", f"- Files: {len(file_rows)}", f"- Operation candidates: {len(operations)}",
        *[f"- `{key}` files: {value}" for key, value in sorted(coverage_counts.items())], "",
        "## Operation counts", "",
        *[f"- `{name}`: {type_counts[name]}" for name in OPERATION_TYPES], "",
        "## Critical interpretation boundaries", "",
        f"- Shell variable expansions: {len(shell_expansions)}; all remain separately catalogued as unresolved environment-read possibilities.",
        "- `NETWORK_SEND` is not proof of exfiltration or successful transfer.",
        "- FILE_READ/NETWORK_SEND co-occurrence is not represented as dataflow.",
        "- Binding-aware Python and JavaScript resolution is reused; shadowed/unbound spellings remain unresolved.",
        "- Unsupported and parse-error files are coverage gaps, not safe negatives.",
        "- Dataset labels are joined only in the separate descriptive EDA CSV and never used for extraction.", "",
    ]
    (output / "rsa_mg2a_statistics_report.md").write_text("\n".join(report), encoding="utf-8")

    deterministic_names = (
        "rsa_mg2a_operation_candidates.parquet", "rsa_mg2a_operations_by_file.csv",
        "rsa_mg2a_operations_by_skill.csv", "rsa_mg2a_operations_by_language.csv",
        "rsa_mg2a_operations_by_operation.csv", "rsa_mg2a_operation_language_distribution.csv",
        "rsa_mg2a_catalog_rule_distribution.csv", "rsa_mg2a_status_distribution.csv",
        "rsa_mg2a_label_descriptive_eda.csv", "rsa_mg2a_statistics_report.md",
    )
    manifest = {
        "schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_tree_sha256": inventory_manifest["dataset_tree_sha256"],
        "input_directories": {"inventory": str(inventory_dir), "mg1_extended": str(mg1_dir)},
        "input_hashes": {
            "inventory_manifest.json": sha256_file(inventory_dir / "inventory_manifest.json"),
            "files.parquet": sha256_file(inventory_dir / "files.parquet"),
            "evaluation_metadata.parquet": sha256_file(inventory_dir / "evaluation_metadata.parquet"),
            "mg1_manifest.json": sha256_file(mg1_dir / "manifest.json"),
            "mg1_ast_entities.parquet": sha256_file(mg1_dir / "ast_entities.parquet"),
            "mg1_callsites.parquet": sha256_file(mg1_dir / "callsites.parquet"),
            "mg1_file_coverage.parquet": sha256_file(mg1_dir / "file_coverage.parquet"),
        },
        "catalog_versions": ["mg2a_python_api_catalog_v1", "mg2a_multilang_catalog_v2"],
        "counts": {"skills": len(all_cases), "files": len(file_rows), "operations": len(operations), "by_type": dict(sorted(type_counts.items()))},
        "runtime_seconds": time.perf_counter() - started, "peak_memory_bytes": None,
        "environment": {"python": platform.python_version(), "os": platform.platform(), "pyarrow": pa.__version__},
        "label_fields_used_for_extraction": False, "rsa_skill_code_executed": False,
        "semantic_boundary": "static candidates only; no execution, maliciousness, exfiltration, success, or dataflow claim",
        "extraction_errors": extraction_errors,
        "outputs": {name: sha256_file(output / name) for name in deterministic_names},
    }
    write_json(output / "rsa_mg2a_manifest.json", manifest)
    validation = validate_statistics(output_dir=output, inventory_dir=inventory_dir, mg1_dir=mg1_dir)
    write_json(output / "rsa_mg2a_validation.json", validation)
    return manifest | {"validation": validation}


def validate_statistics(*, output_dir: Path, inventory_dir: Path, mg1_dir: Path) -> dict[str, Any]:
    output = output_dir.expanduser().resolve()
    inventory_dir = inventory_dir.expanduser().resolve()
    mg1_dir = mg1_dir.expanduser().resolve()
    manifest = json.loads((output / "rsa_mg2a_manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported RSA MG2A schema")
    mg1_report = validate_mg1_rsa(mg1_dir, inventory_dir)
    if mg1_report.get("status") != "valid":
        raise ValueError("MG1 RSA input is not valid")
    if pq.ParquetFile(output / "rsa_mg2a_operation_candidates.parquet").schema_arrow != OPERATION_SCHEMA:
        raise ValueError("operation schema mismatch")
    for name, expected in manifest.get("outputs", {}).items():
        if sha256_file(output / name) != expected:
            raise ValueError(f"output artifact hash mismatch: {name}")
    operations = pq.read_table(output / "rsa_mg2a_operation_candidates.parquet").to_pylist()
    inventory = pq.read_table(inventory_dir / "files.parquet").to_pylist()
    inventory_manifest = json.loads((inventory_dir / "inventory_manifest.json").read_text(encoding="utf-8"))
    expected_input_hashes = {
        "inventory_manifest.json": sha256_file(inventory_dir / "inventory_manifest.json"),
        "files.parquet": sha256_file(inventory_dir / "files.parquet"),
        "evaluation_metadata.parquet": sha256_file(inventory_dir / "evaluation_metadata.parquet"),
        "mg1_manifest.json": sha256_file(mg1_dir / "manifest.json"),
        "mg1_ast_entities.parquet": sha256_file(mg1_dir / "ast_entities.parquet"),
        "mg1_callsites.parquet": sha256_file(mg1_dir / "callsites.parquet"),
        "mg1_file_coverage.parquet": sha256_file(mg1_dir / "file_coverage.parquet"),
    }
    ast_rows = pq.read_table(mg1_dir / "ast_entities.parquet").to_pylist()
    callsites = pq.read_table(mg1_dir / "callsites.parquet").to_pylist()
    ast_ids = {str(row["ast_entity_id"]) for row in ast_rows}
    call_by_id = {str(row["callsite_id"]): row for row in callsites}
    operation_ids = [str(row["operation_id"]) for row in operations]
    errors: list[str] = []
    if manifest.get("input_hashes") != expected_input_hashes:
        errors.append("input artifact hash mismatch")
    if manifest.get("dataset_tree_sha256") != inventory_manifest.get("dataset_tree_sha256"):
        errors.append("dataset provenance mismatch")
    if len(operation_ids) != len(set(operation_ids)):
        errors.append("duplicate operation IDs")
    file_keys = {(str(row["case_id"]), str(row["relative_path"])) for row in inventory}
    for row in operations:
        callsite = call_by_id.get(str(row["callsite_id"]))
        if row["operation_type"] not in OPERATION_TYPES:
            errors.append("unsupported operation type")
        if len(str(row["operation_id"])) != 64 or row["operation_id"] != _operation_id(row):
            errors.append("operation deterministic identity mismatch")
        if row["analysis_status"] not in ANALYSIS_STATUSES:
            errors.append("invalid analysis status")
        if int(row["line_start"]) < 1 or int(row["line_end"]) < int(row["line_start"]):
            errors.append("invalid source span")
        if (row["column_start"] is None) != (row["column_end"] is None):
            errors.append("partial source column span")
        if row["source_ast_entity_id"] not in ast_ids or callsite is None:
            errors.append("foreign-key failure")
            continue
        if (row["case_id"], row["relative_path"]) not in file_keys:
            errors.append("case/file isolation failure")
        fields = ("case_id", "relative_path", "line_start", "line_end", "column_start", "column_end", "evidence_ref")
        if any(row[field] != callsite[field] for field in fields) or row["source_ast_entity_id"] != callsite["ast_entity_id"]:
            errors.append("callsite source-span mismatch")
    shell_expansions = [row for row in operations if row["catalog_rule_id"] == "SHELL_VARIABLE_EXPANSION"]
    if any(row["analysis_status"] != "POSSIBLE_BUT_UNRESOLVED" or row["resolution_status"] != "UNSUPPORTED_RESOLUTION" for row in shell_expansions):
        errors.append("shell expansion semantic boundary failure")
    with (output / "rsa_mg2a_operations_by_file.csv").open(encoding="utf-8", newline="") as handle:
        file_rows = list(csv.DictReader(handle))
    output_file_keys = {(row["case_id"], row["relative_path"]) for row in file_rows}
    if len(file_rows) != len(inventory) or output_file_keys != file_keys:
        errors.append("per-file coverage does not include each inventory file exactly once")
    if sum(int(row["total_operation_candidates"]) for row in file_rows) != len(operations):
        errors.append("per-file operation total mismatch")
    csv_reconciliations = {
        "rsa_mg2a_operations_by_skill.csv": "total_operation_candidates",
        "rsa_mg2a_operations_by_language.csv": "total_operation_candidates",
        "rsa_mg2a_operations_by_operation.csv": "total_candidates",
        "rsa_mg2a_operation_language_distribution.csv": "count",
        "rsa_mg2a_catalog_rule_distribution.csv": "count",
        "rsa_mg2a_status_distribution.csv": "count",
        "rsa_mg2a_label_descriptive_eda.csv": "total_candidates",
    }
    for name, count_field in csv_reconciliations.items():
        with (output / name).open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        if sum(int(row[count_field]) for row in rows) != len(operations):
            errors.append(f"statistics total mismatch: {name}")
    if manifest.get("counts") != {
        "skills": len({str(row["case_id"]) for row in inventory}),
        "files": len(inventory),
        "operations": len(operations),
        "by_type": dict(sorted(Counter(str(row["operation_type"]) for row in operations).items())),
    }:
        errors.append("manifest count mismatch")
    if manifest.get("label_fields_used_for_extraction") is not False or manifest.get("rsa_skill_code_executed") is not False:
        errors.append("manifest safety declaration failure")
    if errors:
        raise ValueError("RSA MG2A validation failed: " + "; ".join(sorted(set(errors))))
    return {
        "status": "valid", "schema_version": SCHEMA_VERSION,
        "skill_count": len({str(row["case_id"]) for row in inventory}), "file_count": len(file_rows),
        "operation_count": len(operations), "duplicate_operation_id_count": 0,
        "foreign_key_error_count": 0, "invalid_source_span_count": 0,
        "shell_variable_expansion_count": len(shell_expansions),
        "unsupported_file_count": sum(row["analysis_coverage_status"] == "unsupported" for row in file_rows),
        "parse_error_file_count": sum(row["analysis_coverage_status"] == "parse_error" for row in file_rows),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build RSA Full MG2A operation statistics without executing skill code")
    parser.add_argument("--inventory-dir", type=Path, required=True)
    parser.add_argument("--mg1-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-source-bytes", type=int, default=16_777_216)
    parser.add_argument("--validate-only", action="store_true", help="independently validate an existing output directory")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.validate_only:
        result = validate_statistics(
            output_dir=args.output_dir, inventory_dir=args.inventory_dir, mg1_dir=args.mg1_dir,
        )
    else:
        result = build_statistics(
            inventory_dir=args.inventory_dir, mg1_dir=args.mg1_dir,
            output_dir=args.output_dir, max_source_bytes=args.max_source_bytes,
        )
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
