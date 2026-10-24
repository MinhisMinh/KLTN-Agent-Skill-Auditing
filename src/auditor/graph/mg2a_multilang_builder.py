"""Build the MG2A multilingual v2 non-Python operation delta."""
from __future__ import annotations

import csv
import hashlib
import json
import platform
import subprocess
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .builder import _check_output_path
from .contracts import (
    EDGE_SCHEMA,
    NODE_SCHEMA,
    EdgeType,
    NodeType,
    ProvenanceLevel,
    versioned_attributes,
    versioned_stable_id,
)
from .mg1_multilang_contracts import (
    CALLSITE_SCHEMA,
    FILE_COVERAGE_SCHEMA,
    SUPPORTED_MG1_MULTILANG_GRAPH_SCHEMAS,
)
from .mg1_multilang_validation import validate_mg1_multilang_directory
from .mg2_validation import validate_mg2a_directory
from .mg2a_multilang_catalog import (
    CatalogDecision,
    catalog_manifest,
    classify_javascript,
    classify_shell,
)
from .mg2a_multilang_contracts import (
    CASE_OPERATION_COVERAGE_COLUMNS,
    CATALOG_RULE_COVERAGE_COLUMNS,
    DISTRIBUTION_COLUMNS,
    LANGUAGE_OPERATION_COVERAGE_COLUMNS,
    MG2A_MULTILANG_CATALOG_VERSION,
    MG2A_MULTILANG_SCHEMA_VERSION,
    MG2A_MULTILANG_TOOL_VERSION,
    MULTILANG_OPERATION_SCHEMA,
    OPERATION_COVERAGE_COLUMNS,
    REVIEW_QUEUE_COLUMNS,
    MultilangResolutionStatus,
)
from .mg2a_multilang_resolution import JavaScriptBindingIndex
from .p1_adapter import sha256_file


_TARGET_LANGUAGES = frozenset({"shell", "javascript", "typescript"})
_PARSED_STATUSES = frozenset({"parsed", "parsed_entity_limit_exceeded", "parsed_depth_limit_exceeded"})


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_csv(path: Path, rows: list[dict[str, Any]], columns: tuple[str, ...]) -> None:
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns))
        writer.writeheader()
        writer.writerows(rows)


def _git_state(workdir: Path) -> dict[str, Any]:
    def run(*args: str) -> str | None:
        try:
            result = subprocess.run(
                ["git", *args], cwd=workdir, check=True, capture_output=True, text=True
            )
            return result.stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return None

    status = run("status", "--porcelain")
    return {
        "commit": run("rev-parse", "HEAD"),
        "branch": run("branch", "--show-current"),
        "dirty": None if status is None else bool(status),
    }


def _load_structural_index(
    mg1_dir: Path,
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    dict[str, dict[str, Any]],
    dict[str, str],
]:
    callsites = [
        row
        for row in pq.read_table(mg1_dir / "callsites.parquet").to_pylist()
        if str(row["language_id"]) in _TARGET_LANGUAGES
    ]
    attributes: dict[str, dict[str, Any]] = {}
    node_path_cases: dict[str, tuple[str, str]] = {}
    parquet = pq.ParquetFile(mg1_dir / "graph_nodes.parquet")
    for batch in parquet.iter_batches(
        columns=["node_id", "case_id", "node_type", "relative_path", "attributes_json"],
        batch_size=32768,
    ):
        for row in batch.to_pylist():
            if row["node_type"] != NodeType.AST_ENTITY.value:
                continue
            value = json.loads(str(row["attributes_json"]))
            if value.get("language_id") not in _TARGET_LANGUAGES:
                continue
            node_id = str(row["node_id"])
            attributes[node_id] = value
            node_path_cases[node_id] = (str(row["case_id"]), str(row["relative_path"]))
    callsite_ids = {str(row["ast_entity_id"]) for row in callsites}
    missing = sorted(callsite_ids - set(attributes))
    if missing:
        raise ValueError(f"MG1 callsites reference missing non-Python AST entities: {missing[:3]}")
    parent_by_id: dict[str, str] = {}
    edge_parquet = pq.ParquetFile(mg1_dir / "graph_edges.parquet")
    for batch in edge_parquet.iter_batches(
        columns=["source_node_id", "target_node_id", "edge_type"], batch_size=32768
    ):
        for row in batch.to_pylist():
            target = str(row["target_node_id"])
            if row["edge_type"] == EdgeType.AST_CONTAINS_ENTITY.value and target in attributes:
                parent_by_id[target] = str(row["source_node_id"])
    for row in callsites:
        key = node_path_cases[str(row["ast_entity_id"])]
        if key != (str(row["case_id"]), str(row["relative_path"])):
            raise ValueError("MG1 callsite case/file identity mismatch")
    return callsites, pq.read_table(mg1_dir / "file_coverage.parquet").to_pylist(), attributes, parent_by_id


def _operation_row(
    *,
    callsite: dict[str, Any],
    decision: CatalogDecision,
    source_graph_schema_version: str,
    source_parser: str,
) -> dict[str, Any]:
    operation_id = versioned_stable_id(
        MG2A_MULTILANG_SCHEMA_VERSION,
        "operation",
        case_id=callsite["case_id"],
        relative_path=callsite["relative_path"],
        ast_entity_id=callsite["ast_entity_id"],
        callsite_id=callsite["callsite_id"],
        operation_type=decision.operation_type,
        catalog_rule_id=decision.rule_id,
        resolved_api_symbol=decision.resolved_api_symbol,
    )
    return {
        "operation_id": operation_id,
        "case_id": callsite["case_id"],
        "relative_path": callsite["relative_path"],
        "language_id": callsite["language_id"],
        "ast_entity_id": callsite["ast_entity_id"],
        "callsite_id": callsite["callsite_id"],
        "operation_type": decision.operation_type,
        "callee_symbol": callsite.get("syntactic_symbol"),
        "resolved_api_symbol": decision.resolved_api_symbol,
        "resolution_status": decision.resolution_status.value,
        "analysis_status": decision.analysis_status.value,
        "catalog_rule_id": decision.rule_id,
        "catalog_version": MG2A_MULTILANG_CATALOG_VERSION,
        "line_start": callsite["line_start"],
        "line_end": callsite["line_end"],
        "column_start": callsite["column_start"],
        "column_end": callsite["column_end"],
        "evidence_ref": callsite["evidence_ref"],
        "uncertainty_flags": list(decision.uncertainty_flags),
        "source_graph_schema_version": source_graph_schema_version,
        "source_parser": source_parser,
    }


def _delta_node(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "node_id": row["operation_id"],
        "case_id": row["case_id"],
        "node_type": NodeType.OPERATION.value,
        "relative_path": row["relative_path"],
        "attributes_json": versioned_attributes(
            MG2A_MULTILANG_SCHEMA_VERSION,
            language_id=row["language_id"],
            operation_type=row["operation_type"],
            callee_symbol=row["callee_symbol"],
            resolved_api_symbol=row["resolved_api_symbol"],
            resolution_status=row["resolution_status"],
            analysis_status=row["analysis_status"],
            catalog_rule_id=row["catalog_rule_id"],
            catalog_version=row["catalog_version"],
            uncertainty_flags=row["uncertainty_flags"],
            source_graph_schema_version=row["source_graph_schema_version"],
            relationship_semantics="static_multilingual_operation_candidate",
        ),
        "evidence_ref": row["evidence_ref"],
    }


def _delta_edge(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "edge_id": versioned_stable_id(
            MG2A_MULTILANG_SCHEMA_VERSION,
            "edge",
            case_id=row["case_id"],
            source_node_id=row["ast_entity_id"],
            target_node_id=row["operation_id"],
            edge_type=EdgeType.AST_REPRESENTS_OPERATION.value,
        ),
        "case_id": row["case_id"],
        "source_node_id": row["ast_entity_id"],
        "target_node_id": row["operation_id"],
        "edge_type": EdgeType.AST_REPRESENTS_OPERATION.value,
        "evidence_ref": row["evidence_ref"],
        "provenance_level": ProvenanceLevel.STATIC_OPERATION.value,
        "attributes_json": versioned_attributes(
            MG2A_MULTILANG_SCHEMA_VERSION,
            relationship_semantics="ast_syntax_supports_operation_candidate",
            analysis_status=row["analysis_status"],
        ),
    }


def _coverage(
    file_coverage: list[dict[str, Any]],
    callsites: list[dict[str, Any]],
    operations: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    call_counts = Counter((str(row["case_id"]), str(row["relative_path"])) for row in callsites)
    ops_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in operations:
        ops_by_file[(str(row["case_id"]), str(row["relative_path"]))].append(row)
    operation_rows: list[dict[str, Any]] = []
    for source in file_coverage:
        language = str(source.get("language_id") or "")
        if language not in _TARGET_LANGUAGES:
            continue
        key = (str(source["case_id"]), str(source["relative_path"]))
        file_ops = ops_by_file[key]
        parsed = str(source["parse_status"]) in _PARSED_STATUSES
        resolved = sum(row["resolution_status"] in {"RESOLVED_IMPORT", "RESOLVED_GLOBAL", "SYNTACTIC_LITERAL"} for row in file_ops)
        catalogued_callsites = len({str(row["callsite_id"]) for row in file_ops})
        operation_rows.append(
            {
                "case_id": key[0],
                "relative_path": key[1],
                "language_id": language,
                "extension": source["extension"],
                "parse_status": source["parse_status"],
                "parser_name": source["parser_name"],
                "operation_analysis_status": "ANALYZED" if parsed else "NOT_SUPPORTED",
                "callsite_count": call_counts[key],
                "catalogued_callsite_count": catalogued_callsites,
                "not_catalogued_callsite_count": call_counts[key] - catalogued_callsites,
                "operation_count": len(file_ops),
                "resolved_operation_count": resolved,
                "unresolved_operation_count": len(file_ops) - resolved,
            }
        )
    operation_rows.sort(key=lambda row: (row["case_id"], row["relative_path"]))
    language_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    case_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in operation_rows:
        language_groups[(str(row["language_id"]), str(row["extension"]))].append(row)
        case_groups[str(row["case_id"])].append(row)
    language_rows: list[dict[str, Any]] = []
    for (language, extension), rows in sorted(language_groups.items()):
        language_rows.append(
            {
                "language_id": language,
                "extension": extension,
                "eligible_file_count": len(rows),
                "parsed_file_count": sum(row["parse_status"] in _PARSED_STATUSES for row in rows),
                "analyzed_file_count": sum(row["operation_analysis_status"] == "ANALYZED" for row in rows),
                "files_with_operation_count": sum(int(row["operation_count"]) > 0 for row in rows),
                "callsite_count": sum(int(row["callsite_count"]) for row in rows),
                "catalogued_callsite_count": sum(int(row["catalogued_callsite_count"]) for row in rows),
                "not_catalogued_callsite_count": sum(int(row["not_catalogued_callsite_count"]) for row in rows),
                "operation_count": sum(int(row["operation_count"]) for row in rows),
                "resolved_operation_count": sum(int(row["resolved_operation_count"]) for row in rows),
                "unresolved_operation_count": sum(int(row["unresolved_operation_count"]) for row in rows),
                "case_count": len({str(row["case_id"]) for row in rows}),
                "cases_with_operation_count": len({str(row["case_id"]) for row in rows if int(row["operation_count"]) > 0}),
            }
        )
    all_cases = sorted({str(row["case_id"]) for row in file_coverage})
    case_rows: list[dict[str, Any]] = []
    for case_id in all_cases:
        rows = case_groups.get(case_id, [])
        count = sum(int(row["operation_count"]) for row in rows)
        unresolved = sum(int(row["unresolved_operation_count"]) for row in rows)
        analyzed = sum(row["operation_analysis_status"] == "ANALYZED" for row in rows)
        case_rows.append(
            {
                "case_id": case_id,
                "eligible_non_python_file_count": len(rows),
                "parsed_non_python_file_count": sum(row["parse_status"] in _PARSED_STATUSES for row in rows),
                "analyzed_non_python_file_count": analyzed,
                "files_with_operation_count": sum(int(row["operation_count"]) > 0 for row in rows),
                "operation_count": count,
                "resolved_operation_count": sum(int(row["resolved_operation_count"]) for row in rows),
                "unresolved_operation_count": unresolved,
                "has_operation_candidate": count > 0,
                "has_unresolved_operation": unresolved > 0,
                "lacks_supported_operation_analysis": analyzed == 0,
            }
        )
    return operation_rows, language_rows, case_rows


def _distribution(counter: Counter[str]) -> list[dict[str, Any]]:
    return [{"value": key, "count": count} for key, count in sorted(counter.items())]


def _review_queue(
    operations: list[dict[str, Any]],
    python_v1: list[dict[str, Any]],
    per_stratum: int = 25,
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for row in operations:
        candidates.append(row)
    for row in python_v1:
        candidates.append(
            {
                **row,
                "language_id": "python",
                "catalog_rule_id": f"PYTHON_V1::{row.get('resolved_api_symbol') or row.get('callee_symbol') or 'unresolved'}",
            }
        )
    strata: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    resolved_values = {"RESOLVED", "RESOLVED_IMPORT", "RESOLVED_GLOBAL", "SYNTACTIC_LITERAL"}
    for row in candidates:
        bucket = "resolved" if row["resolution_status"] in resolved_values else "unresolved"
        strata[(str(row["language_id"]), bucket)].append(row)
    selected: list[dict[str, Any]] = []
    for key, rows in sorted(strata.items()):
        rows.sort(key=lambda row: hashlib.sha256(str(row["operation_id"]).encode("utf-8")).hexdigest())
        selected.extend(rows[:per_stratum])
    output = []
    for row in sorted(selected, key=lambda item: (str(item["language_id"]), str(item["operation_id"]))):
        output.append(
            {
                "operation_id": row["operation_id"],
                "language_id": row["language_id"],
                "case_id": row["case_id"],
                "relative_path": row["relative_path"],
                "line_start": row["line_start"],
                "line_end": row["line_end"],
                "column_start": row["column_start"],
                "column_end": row["column_end"],
                "catalog_rule_id": row["catalog_rule_id"],
                "proposed_operation_type": row["operation_type"],
                "resolution_status": row["resolution_status"],
                "analysis_status": row["analysis_status"],
                "evidence_ref": row["evidence_ref"],
                "human_verdict": "",
                "reviewer_id": "",
                "review_notes": "",
            }
        )
    return output


def build_mg2a_multilang(
    *,
    mg1_multilang_dir: Path,
    mg2a_v1_dir: Path,
    output_dir: Path,
    review_per_stratum: int = 25,
    protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    if review_per_stratum <= 0:
        raise ValueError("--review-per-stratum must be positive")
    started = time.perf_counter()
    mg1_multilang_dir = mg1_multilang_dir.expanduser().resolve()
    mg2a_v1_dir = mg2a_v1_dir.expanduser().resolve()
    protected = (
        protected_dataset_root.expanduser().resolve()
        if protected_dataset_root is not None
        else (Path.cwd() / "Project" / "Dataset").resolve()
    )
    output_dir = _check_output_path(output_dir, protected, mg1_multilang_dir)
    mg1_validation = validate_mg1_multilang_directory(mg1_multilang_dir)
    if mg1_validation.get("status") != "valid":
        raise ValueError("MG1 multilingual input is not valid")
    mg1_manifest = json.loads((mg1_multilang_dir / "graph_manifest.json").read_text(encoding="utf-8"))
    graph_schema = str(mg1_manifest.get("schema_version"))
    if graph_schema not in SUPPORTED_MG1_MULTILANG_GRAPH_SCHEMAS:
        raise ValueError("incompatible MG1 multilingual schema")
    v1_validation = validate_mg2a_directory(mg2a_v1_dir)
    if v1_validation.get("status") != "valid":
        raise ValueError("MG2A Python v1 input is not valid")
    parser_registry = json.loads((mg1_multilang_dir / "parser_registry.json").read_text(encoding="utf-8"))
    python_v1 = pq.read_table(mg2a_v1_dir / "operations.parquet").to_pylist()

    callsites, file_coverage, attributes, parent_by_id = _load_structural_index(mg1_multilang_dir)
    js_attributes = {
        node_id: value
        for node_id, value in attributes.items()
        if value.get("language_id") in {"javascript", "typescript"}
    }
    js_index = JavaScriptBindingIndex(js_attributes, parent_by_id)
    shell_functions: dict[tuple[str, str], set[str]] = defaultdict(set)
    # Reconstruct function file identity without loading prohibited fields.
    node_identity: dict[str, tuple[str, str]] = {}
    parquet = pq.ParquetFile(mg1_multilang_dir / "graph_nodes.parquet")
    for batch in parquet.iter_batches(columns=["node_id", "case_id", "relative_path"], batch_size=65536):
        for row in batch.to_pylist():
            node_id = str(row["node_id"])
            if node_id in attributes:
                node_identity[node_id] = (str(row["case_id"]), str(row["relative_path"]))
    for node_id, value in attributes.items():
        if value.get("language_id") == "shell" and value.get("normalized_kind") == "FUNCTION":
            name = value.get("syntactic_symbol")
            if isinstance(name, str) and node_id in node_identity:
                shell_functions[node_identity[node_id]].add(name.casefold())

    operations: list[dict[str, Any]] = []
    for callsite in callsites:
        ast_values = attributes[str(callsite["ast_entity_id"])]
        language = str(callsite["language_id"])
        if language == "shell":
            decisions = classify_shell(
                callsite,
                ast_values,
                shell_functions[(str(callsite["case_id"]), str(callsite["relative_path"]))],
            )
        else:
            decisions = classify_javascript(callsite, js_index)
        for decision in decisions:
            operations.append(
                _operation_row(
                    callsite=callsite,
                    decision=decision,
                    source_graph_schema_version=graph_schema,
                    source_parser=str(ast_values["parser_name"]),
                )
            )
    operations.sort(
        key=lambda row: (
            str(row["case_id"]), str(row["relative_path"]), int(row["line_start"]),
            int(row["column_start"] or -1), str(row["operation_type"]), str(row["operation_id"]),
        )
    )
    nodes = [_delta_node(row) for row in operations]
    edges = [_delta_edge(row) for row in operations]
    operation_coverage, language_coverage, case_coverage = _coverage(file_coverage, callsites, operations)
    type_counts = Counter(str(row["operation_type"]) for row in operations)
    resolution_counts = Counter(str(row["resolution_status"]) for row in operations)
    analysis_counts = Counter(str(row["analysis_status"]) for row in operations)
    language_counts = Counter(str(row["language_id"]) for row in operations)
    catalog_counts = Counter((str(row["catalog_rule_id"]), str(row["language_id"]), str(row["operation_type"])) for row in operations)
    catalog_rows = [
        {"catalog_rule_id": key[0], "language_id": key[1], "operation_type": key[2], "count": count}
        for key, count in sorted(catalog_counts.items())
    ]
    review_queue = _review_queue(operations, python_v1, review_per_stratum)
    v1_ids = {str(row["operation_id"]) for row in python_v1}
    v2_ids = {str(row["operation_id"]) for row in operations}
    comparison = {
        "status": "valid_non_python_delta",
        "strategy": "MG2A Python v1 remains authoritative; v2 exports non-Python operations only",
        "cross_version_mapping_identity": [
            "case_id", "relative_path", "exact source span", "operation_type", "normalized catalog identity"
        ],
        "python_v1_operation_count": len(python_v1),
        "python_v2_operation_count": 0,
        "new_non_python_operation_count": len(operations),
        "cross_version_matched_operation_count": 0,
        "duplicate_operation_id_count_across_versions": len(v1_ids & v2_ids),
        "unmatched_python_v1_operation_count": len(python_v1),
        "conflicting_operation_count": 0,
        "final_combined_unique_operation_count": len(v1_ids | v2_ids),
        "silent_python_concatenation_performed": False,
        "python_v1_manifest_sha256": sha256_file(mg2a_v1_dir / "operation_manifest.json"),
    }
    if comparison["duplicate_operation_id_count_across_versions"]:
        raise ValueError("MG2A v1/v2 operation IDs collide")

    output_dir.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(operations, schema=MULTILANG_OPERATION_SCHEMA), output_dir / "operations.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(nodes, schema=NODE_SCHEMA), output_dir / "operation_nodes.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(edges, schema=EDGE_SCHEMA), output_dir / "operation_edges.parquet", compression="zstd")
    _write_csv(output_dir / "operation_coverage.csv", operation_coverage, OPERATION_COVERAGE_COLUMNS)
    _write_csv(output_dir / "language_operation_coverage.csv", language_coverage, LANGUAGE_OPERATION_COVERAGE_COLUMNS)
    _write_csv(output_dir / "case_operation_coverage.csv", case_coverage, CASE_OPERATION_COVERAGE_COLUMNS)
    _write_csv(output_dir / "operation_type_distribution.csv", _distribution(type_counts), DISTRIBUTION_COLUMNS)
    _write_csv(output_dir / "resolution_status_distribution.csv", _distribution(resolution_counts), DISTRIBUTION_COLUMNS)
    _write_csv(output_dir / "analysis_status_distribution.csv", _distribution(analysis_counts), DISTRIBUTION_COLUMNS)
    _write_csv(output_dir / "catalog_rule_coverage.csv", catalog_rows, CATALOG_RULE_COVERAGE_COLUMNS)
    _write_csv(output_dir / "operation_review_queue.csv", review_queue, REVIEW_QUEUE_COLUMNS)
    _write_json(output_dir / "mg2a_v1_v2_comparison.json", comparison)
    _write_json(output_dir / "catalog_manifest.json", catalog_manifest())
    target_callsite_count = sum(int(row["callsite_count"]) for row in operation_coverage)
    catalogued_callsite_count = sum(int(row["catalogued_callsite_count"]) for row in operation_coverage)
    report_lines = [
        "# MG2A Multilingual Operation Coverage",
        "",
        f"- Cases: {len(case_coverage):,}",
        f"- Source files (all MG1 languages): {len(file_coverage):,}",
        f"- Eligible non-Python files: {len(operation_coverage):,}",
        f"- Parsed/analyzed non-Python files: {sum(row['operation_analysis_status'] == 'ANALYZED' for row in operation_coverage):,}",
        f"- Non-Python callsites: {target_callsite_count:,}",
        f"- Catalogued callsites: {catalogued_callsite_count:,}",
        f"- Not-catalogued callsites: {target_callsite_count - catalogued_callsite_count:,}",
        f"- Non-Python operation candidates: {len(operations):,}",
        f"- Cases with at least one non-Python candidate: {sum(bool(row['has_operation_candidate']) for row in case_coverage):,}",
        f"- Cases with unresolved candidates: {sum(bool(row['has_unresolved_operation']) for row in case_coverage):,}",
        f"- Cases lacking supported non-Python operation analysis: {sum(bool(row['lacks_supported_operation_analysis']) for row in case_coverage):,}",
        f"- Authoritative Python-v1 operations: {len(python_v1):,}",
        f"- Combined unique operations under the merge contract: {comparison['final_combined_unique_operation_count']:,}",
        "",
        "## Candidate distributions",
        "",
        "| Dimension | Value | Count |",
        "|---|---|---:|",
    ]
    for dimension, counts in (
        ("language", language_counts),
        ("operation_type", type_counts),
        ("resolution_status", resolution_counts),
        ("analysis_status", analysis_counts),
    ):
        report_lines.extend(
            f"| {dimension} | `{value}` | {count:,} |" for value, count in sorted(counts.items())
        )
    report_lines.extend(
        [
            "",
            "These are static candidates, not confirmed behavior, maliciousness, policy violations, dataflow, or risk edges. "
            "Zero candidates is not evidence that a Skill is safe. No reviewed precision/recall metrics are available.",
            "",
        ]
    )
    report = "\n".join(report_lines)
    (output_dir / "operation_coverage_report.md").write_text(report, encoding="utf-8")

    artifact_names = (
        "operations.parquet", "operation_nodes.parquet", "operation_edges.parquet",
        "operation_coverage.csv", "language_operation_coverage.csv", "case_operation_coverage.csv",
        "operation_type_distribution.csv", "resolution_status_distribution.csv",
        "analysis_status_distribution.csv", "catalog_rule_coverage.csv", "operation_review_queue.csv",
        "mg2a_v1_v2_comparison.json", "catalog_manifest.json", "operation_coverage_report.md",
    )
    manifest = {
        "schema_version": MG2A_MULTILANG_SCHEMA_VERSION,
        "catalog_version": MG2A_MULTILANG_CATALOG_VERSION,
        "tool": {"name": "kltn-auditor-mg2a-multilang", "version": MG2A_MULTILANG_TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "git": _git_state(Path.cwd()),
        "environment": {"python": platform.python_version(), "platform": platform.platform(), "pyarrow": pa.__version__},
        "input_directories": {"mg1_multilang": str(mg1_multilang_dir), "mg2a_python_v1": str(mg2a_v1_dir)},
        "source_artifacts": {
            "mg1_manifest": {"path": str(mg1_multilang_dir / "graph_manifest.json"), "sha256": sha256_file(mg1_multilang_dir / "graph_manifest.json")},
            "mg1_graph_nodes": {"path": str(mg1_multilang_dir / "graph_nodes.parquet"), "sha256": sha256_file(mg1_multilang_dir / "graph_nodes.parquet")},
            "mg1_graph_edges": {"path": str(mg1_multilang_dir / "graph_edges.parquet"), "sha256": sha256_file(mg1_multilang_dir / "graph_edges.parquet")},
            "mg1_callsites": {"path": str(mg1_multilang_dir / "callsites.parquet"), "sha256": sha256_file(mg1_multilang_dir / "callsites.parquet")},
            "mg1_file_coverage": {"path": str(mg1_multilang_dir / "file_coverage.parquet"), "sha256": sha256_file(mg1_multilang_dir / "file_coverage.parquet")},
            "mg1_validation": {"path": str(mg1_multilang_dir / "mg1_multilang_validation.json"), "sha256": sha256_file(mg1_multilang_dir / "mg1_multilang_validation.json")},
            "mg1_callsite_contract": {"path": str(mg1_multilang_dir / "mg2a_callsite_contract.json"), "sha256": sha256_file(mg1_multilang_dir / "mg2a_callsite_contract.json")},
            "mg1_parser_registry": {"path": str(mg1_multilang_dir / "parser_registry.json"), "sha256": sha256_file(mg1_multilang_dir / "parser_registry.json")},
            "mg2a_v1_manifest": {"path": str(mg2a_v1_dir / "operation_manifest.json"), "sha256": sha256_file(mg2a_v1_dir / "operation_manifest.json")},
            "mg2a_v1_operations": {"path": str(mg2a_v1_dir / "operations.parquet"), "sha256": sha256_file(mg2a_v1_dir / "operations.parquet")},
        },
        "artifact_counts": {"operations": len(operations), "operation_nodes": len(nodes), "operation_edges": len(edges), "review_queue": len(review_queue)},
        "operation_counts_by_language": dict(sorted(language_counts.items())),
        "operation_counts_by_type": dict(sorted(type_counts.items())),
        "resolution_status_counts": dict(sorted(resolution_counts.items())),
        "analysis_status_counts": dict(sorted(analysis_counts.items())),
        "case_count": len(case_coverage),
        "file_count": len(file_coverage),
        "operation_eligible_file_count": len(operation_coverage),
        "parser_versions": parser_registry.get("parsers", []),
        "parser_dependency_versions": parser_registry.get("dependency_versions", {}),
        "failure_count": sum(str(row["parse_status"]) not in _PARSED_STATUSES and row.get("language_id") in _TARGET_LANGUAGES for row in file_coverage),
        "runtime": {"wall_seconds": time.perf_counter() - started, "peak_memory_bytes": None, "memory_observation": "not instrumented"},
        "output_artifacts": {name: {"sha256": sha256_file(output_dir / name), "size_bytes": (output_dir / name).stat().st_size} for name in artifact_names},
        "contains_python_v2_operations": False,
        "contains_behavioral_dataflow_edges": False,
        "contains_predicted_risk_edges": False,
        "contains_confirmed_malicious_behavior": False,
        "mg2b_v1_modified": False,
        "mg3_regenerated": False,
        "validation_status": "pending_independent_validation",
    }
    _write_json(output_dir / "operation_manifest.json", manifest)
    from .mg2a_multilang_validation import validate_mg2a_multilang_directory

    validation = validate_mg2a_multilang_directory(
        output_dir,
        mg1_multilang_dir=mg1_multilang_dir,
        mg2a_v1_dir=mg2a_v1_dir,
        require_stored_validation=False,
    )
    manifest["validation_status"] = "valid"
    _write_json(output_dir / "operation_manifest.json", manifest)
    _write_json(output_dir / "operation_validation.json", validation)
    return {
        "status": "valid",
        "schema_version": MG2A_MULTILANG_SCHEMA_VERSION,
        "output_dir": str(output_dir),
        "operation_count": len(operations),
        "operation_counts_by_language": dict(sorted(language_counts.items())),
        "operation_counts_by_type": dict(sorted(type_counts.items())),
        "resolution_status_counts": dict(sorted(resolution_counts.items())),
        "analysis_status_counts": dict(sorted(analysis_counts.items())),
        "python_v1_v2_comparison": comparison,
        "runtime_seconds": manifest["runtime"]["wall_seconds"],
    }
