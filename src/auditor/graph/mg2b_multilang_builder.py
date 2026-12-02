"""Build the MG2B multilingual conservative non-Python dataflow delta."""
from __future__ import annotations

import csv
import hashlib
import json
import platform
import subprocess
import time
import tracemalloc
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .builder import _check_output_path
from .contracts import EDGE_SCHEMA, EdgeType, ProvenanceLevel, versioned_attributes, versioned_stable_id
from .mg1_multilang_contracts import MG1_MULTILANG_GRAPH_SCHEMA_VERSION
from .mg1_multilang_validation import validate_mg1_multilang_directory
from .mg2_dataflow import SINK_TYPES, SOURCE_TYPES
from .mg2a_multilang_contracts import (
    MG2A_MULTILANG_CATALOG_VERSION,
    MG2A_MULTILANG_SCHEMA_VERSION,
    MULTILANG_OPERATION_SCHEMA,
)
from .mg2a_multilang_validation import validate_mg2a_multilang_directory
from .mg2b_multilang_contracts import (
    DISTRIBUTION_COLUMNS, EVIDENCE_SCHEMA, FILE_COVERAGE_COLUMNS, FLOW_SCHEMA,
    LANGUAGE_COVERAGE_COLUMNS, LIMITATION_COLUMNS,
    MG2B_MULTILANG_RULE_VERSION, MG2B_MULTILANG_SCHEMA_VERSION,
    MG2B_MULTILANG_TOOL_VERSION, REVIEW_QUEUE_COLUMNS,
)
from .mg2b_multilang_dataflow import MultilangAnalysisBudgetExceeded, analyze_multilang_dataflow
from .mg2b_multilang_validation import ARTIFACT_NAMES, validate_multilang_flow_rows
from .mg2b_validation import validate_mg2b_directory
from .p1_adapter import sha256_file


TARGET_LANGUAGES = frozenset({"shell", "javascript", "typescript"})
P1_COLUMNS = ("case_id", "relative_path", "archive_path", "sha256", "size_bytes", "decode_status")


def _json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} must contain an object")
    return value


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_csv(path: Path, rows: list[dict[str, Any]], columns: tuple[str, ...]) -> None:
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns))
        writer.writeheader(); writer.writerows(rows)


def _read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _git_state(workdir: Path) -> dict[str, Any]:
    def run(*args: str) -> str | None:
        try:
            result = subprocess.run(["git", *args], cwd=workdir, check=True, capture_output=True, text=True)
            return result.stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return None
    status = run("status", "--porcelain")
    return {"commit": run("rev-parse", "HEAD"), "branch": run("branch", "--show-current"), "dirty": None if status is None else bool(status)}


def _artifact(path: Path) -> dict[str, Any]:
    return {"path": str(path.resolve()), "sha256": sha256_file(path)}


def _flow_edge(flow: dict[str, Any]) -> dict[str, Any]:
    return {
        "edge_id": versioned_stable_id(
            MG2B_MULTILANG_SCHEMA_VERSION, "edge", case_id=flow["case_id"],
            source_node_id=flow["source_operation_id"], target_node_id=flow["sink_operation_id"],
            edge_type=EdgeType.STATIC_DATA_DEPENDENCY.value, flow_id=flow["flow_id"],
        ),
        "case_id": flow["case_id"], "source_node_id": flow["source_operation_id"],
        "target_node_id": flow["sink_operation_id"],
        "edge_type": EdgeType.STATIC_DATA_DEPENDENCY.value,
        "evidence_ref": f"mg2b-multilang:flow:{flow['flow_id']}",
        "provenance_level": ProvenanceLevel.STATIC_DATAFLOW.value,
        "attributes_json": versioned_attributes(
            MG2B_MULTILANG_SCHEMA_VERSION, flow_id=flow["flow_id"],
            flow_status=flow["flow_status"], flow_kind=flow["flow_kind"],
            relationship_semantics="conservative_intraprocedural_non_python_static_data_dependency",
        ),
    }


def _evidence_rows(flows: list[dict[str, Any]], file_hashes: dict[tuple[str, str], str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for flow in flows:
        file_hash = file_hashes[(str(flow["case_id"]), str(flow["relative_path"]))]
        for index, step in enumerate(json.loads(str(flow["propagation_steps"]))):
            evidence_ref = (
                f"mg2b-v2:file-sha256:{file_hash}:{step['step_kind']}:"
                f"L{step['line_start']}-L{step['line_end']}"
            )
            rows.append({
                "evidence_id": versioned_stable_id(
                    MG2B_MULTILANG_SCHEMA_VERSION, "evidence", flow_id=flow["flow_id"],
                    step_index=index, step=step,
                ),
                "flow_id": flow["flow_id"], "case_id": flow["case_id"],
                "relative_path": flow["relative_path"], "language_id": flow["language_id"],
                "step_index": index, "step_kind": step["step_kind"],
                "symbol": step.get("symbol"), "line_start": step["line_start"],
                "line_end": step["line_end"], "column_start": step.get("column_start"),
                "column_end": step.get("column_end"), "evidence_ref": evidence_ref,
                "uncertain": bool(step.get("uncertain")),
                "schema_version": MG2B_MULTILANG_SCHEMA_VERSION,
            })
    return rows


def _review_queue(flows: list[dict[str, Any]], per_stratum: int) -> list[dict[str, Any]]:
    strata: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in flows:
        strata[(str(row["language_id"]), str(row["flow_status"]), str(row["flow_kind"]), f"{row['source_operation_type']}->{row['sink_operation_type']}")].append(row)
    selected: list[dict[str, Any]] = []
    for key in sorted(strata):
        selected.extend(sorted(strata[key], key=lambda row: str(row["flow_id"]))[:per_stratum])
    return [
        {name: ("" if name in {"human_verdict", "reviewer_id", "review_notes"} else row[name]) for name in REVIEW_QUEUE_COLUMNS}
        for row in sorted(selected, key=lambda item: (str(item["language_id"]), str(item["flow_id"])))
    ]


def _quality_report(validation: dict[str, Any], coverage: list[dict[str, Any]], limitations: Counter[tuple[str, str]]) -> str:
    supported = validation["flow_status_counts"].get("STATICALLY_SUPPORTED", 0)
    unresolved = validation["flow_status_counts"].get("POSSIBLE_BUT_UNRESOLVED", 0)
    lines = [
        "# MG2B Multilingual Conservative Dataflow v2 — Scientific Quality Report", "",
        "**Status:** OBSERVED from this reproducible static run; candidates are not confirmed behavior or maliciousness.", "",
        "## Coverage", "",
        f"- Flow candidates: {validation['flow_count']:,}.",
        f"- Statically supported: {supported:,}.",
        f"- Possible but unresolved: {unresolved:,}.",
        f"- File-level coverage rows: {len(coverage):,}.",
    ]
    for language, count in validation["flow_counts_by_language"].items():
        lines.append(f"- {language}: {count:,} flow candidates.")
    lines += ["", "## Interpretation boundary", "", "No emitted flow proves runtime execution, successful transfer, authorization conflict, or malicious intent. A missing flow means only that this bounded analysis found no supported relationship.", "", "## Known limitations", ""]
    for (language, limitation), count in sorted(limitations.items(), key=lambda item: (-item[1], item[0]))[:30]:
        lines.append(f"- `{language}` / `{limitation}`: {count:,} observations.")
    lines += ["", "The implementation is intraprocedural and per-file. It does not claim general interprocedural, cross-file, implicit-flow, complete alias, complete shell-expansion, callback/promise, or whole-program points-to support.", ""]
    return "\n".join(lines)


def build_mg2b_multilang(
    *, mg1_multilang_dir: Path, mg2a_multilang_dir: Path, mg2b_v1_dir: Path,
    output_dir: Path, max_source_bytes: int = 16_777_216,
    max_statements_per_file: int = 10_000, max_ast_nodes_per_file: int = 100_000,
    max_propagation_depth: int = 256, max_candidate_pairs_per_file: int = 10_000,
    review_per_stratum: int = 10, max_files_per_language: int | None = None,
    protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    budgets = {
        "max_source_bytes": max_source_bytes,
        "max_statements_per_file": max_statements_per_file,
        "max_ast_nodes_per_file": max_ast_nodes_per_file,
        "max_propagation_depth": max_propagation_depth,
        "max_candidate_pairs_per_file": max_candidate_pairs_per_file,
        "review_per_stratum": review_per_stratum,
    }
    if any(value <= 0 for value in budgets.values()) or (max_files_per_language is not None and max_files_per_language <= 0):
        raise ValueError("all MG2B multilingual budgets must be positive")
    budgets["max_files_per_language"] = max_files_per_language
    started = time.perf_counter()
    mg1_dir = mg1_multilang_dir.expanduser().resolve()
    mg2a_dir = mg2a_multilang_dir.expanduser().resolve()
    mg2b_v1_dir = mg2b_v1_dir.expanduser().resolve()
    protected = protected_dataset_root.expanduser().resolve() if protected_dataset_root else (Path.cwd() / "Project" / "Dataset").resolve()
    output = _check_output_path(output_dir, protected, mg1_dir)
    output = _check_output_path(output, protected, mg2a_dir)
    output = _check_output_path(output, protected, mg2b_v1_dir)

    mg2a_report = validate_mg2a_multilang_directory(mg2a_dir, mg1_multilang_dir=mg1_dir)
    mg1_report = {"status": mg2a_report.get("mg1_input_validation_status")}
    mg1_manifest = _json(mg1_dir / "graph_manifest.json")
    if mg1_manifest.get("schema_version") != MG1_MULTILANG_GRAPH_SCHEMA_VERSION:
        raise ValueError("MG2B multilingual requires the exact MG1 multilingual v2.1 schema")
    mg2a_manifest = _json(mg2a_dir / "operation_manifest.json")
    if mg2a_manifest.get("schema_version") != MG2A_MULTILANG_SCHEMA_VERSION or mg2a_manifest.get("catalog_version") != MG2A_MULTILANG_CATALOG_VERSION:
        raise ValueError("MG2B multilingual requires MG2A multilingual v2 and its v2 catalog")
    if Path(str(mg2a_manifest["input_directories"]["mg1_multilang"])).expanduser().resolve() != mg1_dir:
        raise ValueError("MG2A provenance does not bind to the supplied MG1 v2.1 directory")
    mg2b_v1_report = validate_mg2b_directory(mg2b_v1_dir)

    archive_meta = mg1_manifest.get("source_artifacts", {}).get("canonical_archive", {})
    p1_meta = mg1_manifest.get("source_artifacts", {}).get("p1_file_features", {})
    archive_path = Path(str(archive_meta.get("path", ""))).expanduser().resolve()
    p1_path = Path(str(p1_meta.get("path", ""))).expanduser().resolve()
    if not archive_path.is_file() or sha256_file(archive_path) != archive_meta.get("sha256"):
        raise ValueError("MG1 canonical archive provenance is unavailable or hash-mismatched")
    if not p1_path.is_file() or sha256_file(p1_path) != p1_meta.get("sha256"):
        raise ValueError("MG1 P1 file-feature provenance is unavailable or hash-mismatched")
    if pq.ParquetFile(mg2a_dir / "operations.parquet").schema_arrow != MULTILANG_OPERATION_SCHEMA:
        raise ValueError("MG2A multilingual operation schema mismatch")

    operations = pq.read_table(mg2a_dir / "operations.parquet").to_pylist()
    if any(row["language_id"] not in TARGET_LANGUAGES for row in operations):
        raise ValueError("MG2A multilingual contains a language outside the non-Python delta")
    operations_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in operations:
        operations_by_file[(str(row["case_id"]), str(row["relative_path"]))].append(row)
    if max_files_per_language is not None:
        selected_keys: set[tuple[str, str]] = set()
        for language in sorted(TARGET_LANGUAGES):
            candidates = [
                key for key, rows in sorted(operations_by_file.items())
                if rows[0]["language_id"] == language
                and any(row["operation_type"] in SOURCE_TYPES for row in rows)
                and any(row["operation_type"] in SINK_TYPES for row in rows)
            ]
            selected_keys.update(candidates[:max_files_per_language])
        operations_by_file = defaultdict(list, {key: operations_by_file[key] for key in sorted(selected_keys)})
    p1_schema = pq.ParquetFile(p1_path).schema_arrow
    if any(name not in p1_schema.names for name in P1_COLUMNS):
        raise ValueError("P1 file features lack required archive provenance columns")
    p1_rows = pq.read_table(p1_path, columns=list(P1_COLUMNS)).to_pylist()
    p1_by_file = {(str(row["case_id"]), str(row["relative_path"])): row for row in p1_rows}
    if len(p1_by_file) != len(p1_rows):
        raise ValueError("P1 file features contain duplicate file keys")
    if set(operations_by_file) - set(p1_by_file):
        raise ValueError("MG2A operations reference files absent from P1 provenance")

    coverage_source = _read_csv(mg2a_dir / "operation_coverage.csv")
    if max_files_per_language is not None:
        coverage_source = [row for row in coverage_source if (row["case_id"], row["relative_path"]) in operations_by_file]
    coverage_keys = [(row["case_id"], row["relative_path"]) for row in coverage_source]
    if len(coverage_keys) != len(set(coverage_keys)):
        raise ValueError("MG2A operation coverage contains duplicate file keys")
    flow_rows: list[dict[str, Any]] = []
    stats_by_file: dict[tuple[str, str], dict[str, Any]] = {}
    limitations: Counter[tuple[str, str]] = Counter()
    file_hashes: dict[tuple[str, str], str] = {}
    tracemalloc.start()
    with zipfile.ZipFile(archive_path, "r") as archive:
        archive_names = Counter(info.filename for info in archive.infolist())
        for key in sorted(operations_by_file):
            file_operations = operations_by_file[key]
            language = str(file_operations[0]["language_id"])
            source_count = sum(row["operation_type"] in SOURCE_TYPES for row in file_operations)
            sink_count = sum(row["operation_type"] in SINK_TYPES for row in file_operations)
            stats: dict[str, Any] = {
                "analysis_status": "NOT_ANALYZED_NO_SOURCE_SINK_PAIR",
                "statement_count": 0, "ast_node_count": 0,
                "unsupported_construct_count": 0,
            }
            stats_by_file[key] = stats
            if not source_count or not sink_count:
                continue
            p1_row = p1_by_file[key]
            file_hashes[key] = str(p1_row["sha256"])
            if p1_row["decode_status"] != "decoded":
                stats["analysis_status"] = "DECODE_UNAVAILABLE"
                limitations[(language, "decode_unavailable")] += 1
                continue
            if int(p1_row["size_bytes"]) > max_source_bytes:
                stats["analysis_status"] = "BUDGET_EXCEEDED:max_source_bytes"
                limitations[(language, "budget_exceeded:max_source_bytes")] += 1
                continue
            member = str(p1_row["archive_path"])
            if archive_names[member] != 1:
                raise ValueError(f"expected one canonical archive member for {key[0]}/{key[1]}")
            info = archive.getinfo(member)
            if info.file_size != int(p1_row["size_bytes"]):
                raise ValueError(f"archive size mismatch for {key[0]}/{key[1]}")
            data = archive.read(info)
            if hashlib.sha256(data).hexdigest() != str(p1_row["sha256"]):
                raise ValueError(f"archive hash mismatch for {key[0]}/{key[1]}")
            try:
                file_flows, analyzer_stats = analyze_multilang_dataflow(
                    case_id=key[0], relative_path=key[1], language_id=language,
                    file_sha256=str(p1_row["sha256"]), data=data,
                    operations=file_operations, max_statements=max_statements_per_file,
                    max_ast_nodes=max_ast_nodes_per_file,
                    max_propagation_depth=max_propagation_depth,
                    max_candidate_pairs=max_candidate_pairs_per_file,
                )
                stats.update(analyzer_stats); stats["analysis_status"] = "ANALYZED"
                flow_rows.extend(file_flows)
                limitations[(language, "unsupported_construct")] += analyzer_stats["unsupported_construct_count"]
                for flow in file_flows:
                    for limitation in json.loads(str(flow["limitations"])):
                        limitations[(language, str(limitation))] += 1
            except MultilangAnalysisBudgetExceeded as exc:
                stats["analysis_status"] = f"BUDGET_EXCEEDED:{exc}"
                limitations[(language, f"budget_exceeded:{exc}")] += 1
            except (ImportError, ModuleNotFoundError, MemoryError, RecursionError, ValueError) as exc:
                stats["analysis_status"] = f"ANALYSIS_ERROR:{type(exc).__name__}"
                limitations[(language, f"analysis_error:{type(exc).__name__}")] += 1
    _current, peak_memory = tracemalloc.get_traced_memory(); tracemalloc.stop()

    flow_rows.sort(key=lambda row: (str(row["case_id"]), str(row["relative_path"]), str(row["flow_id"])))
    # File hashes are also needed for flows; every flow can only originate in an analyzed file.
    evidence_rows = _evidence_rows(flow_rows, file_hashes)
    edges = [_flow_edge(row) for row in flow_rows]
    validation = validate_multilang_flow_rows(flow_rows, evidence_rows, edges, operations)
    if validation["status"] != "valid":
        raise ValueError("MG2B multilingual row validation failed: " + "; ".join(validation["errors"]))

    flows_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in flow_rows:
        flows_by_file[(str(row["case_id"]), str(row["relative_path"]))].append(row)
    coverage: list[dict[str, Any]] = []
    for original in coverage_source:
        key = (original["case_id"], original["relative_path"])
        rows = flows_by_file[key]
        stats = stats_by_file.get(key, {"analysis_status": "NOT_ANALYZED_NO_OPERATIONS", "statement_count": 0, "ast_node_count": 0, "unsupported_construct_count": 0})
        file_ops = operations_by_file.get(key, [])
        coverage.append({
            "case_id": key[0], "relative_path": key[1], "language_id": original["language_id"],
            "operation_count": len(file_ops),
            "source_operation_count": sum(row["operation_type"] in SOURCE_TYPES for row in file_ops),
            "sink_operation_count": sum(row["operation_type"] in SINK_TYPES for row in file_ops),
            "analysis_status": stats["analysis_status"], "statement_count": stats["statement_count"],
            "ast_node_count": stats["ast_node_count"], "unsupported_construct_count": stats["unsupported_construct_count"],
            "flow_candidate_count": len(rows),
            "statically_supported_flow_count": sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in rows),
            "possible_but_unresolved_flow_count": sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in rows),
            "limitation_count": sum(len(json.loads(str(row["limitations"]))) for row in rows),
        })
    language_coverage: list[dict[str, Any]] = []
    for language in sorted(TARGET_LANGUAGES):
        files = [row for row in coverage if row["language_id"] == language]
        rows = [row for row in flow_rows if row["language_id"] == language]
        language_coverage.append({
            "language_id": language, "eligible_file_count": len(files),
            "analyzed_file_count": sum(row["analysis_status"] == "ANALYZED" for row in files),
            "budget_exceeded_file_count": sum(str(row["analysis_status"]).startswith("BUDGET_EXCEEDED") for row in files),
            "analysis_error_file_count": sum(str(row["analysis_status"]).startswith("ANALYSIS_ERROR") for row in files),
            "operation_count": sum(int(row["operation_count"]) for row in files),
            "source_operation_count": sum(int(row["source_operation_count"]) for row in files),
            "sink_operation_count": sum(int(row["sink_operation_count"]) for row in files),
            "flow_candidate_count": len(rows),
            "statically_supported_flow_count": sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in rows),
            "possible_but_unresolved_flow_count": sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in rows),
            "case_count": len({row["case_id"] for row in files}),
            "cases_with_flow_count": len({row["case_id"] for row in rows}),
        })

    status_distribution = [{"value": key, "count": value} for key, value in sorted(Counter(str(row["flow_status"]) for row in flow_rows).items())]
    pair_distribution = [{"value": key, "count": value} for key, value in sorted(Counter(f"{row['source_operation_type']}->{row['sink_operation_type']}" for row in flow_rows).items())]
    limitation_rows = [{"language_id": language, "limitation": limitation, "count": count} for (language, limitation), count in sorted(limitations.items()) if count]
    review = _review_queue(flow_rows, review_per_stratum)
    comparison = {
        "schema_version": "mg2b_v1_v2_comparison_v1",
        "python_mg2b_v1_flow_count": mg2b_v1_report["flow_count"],
        "non_python_mg2b_v2_flow_count": len(flow_rows),
        "language_sets_are_disjoint": True,
        "python_v1_languages": ["python"],
        "multilang_v2_delta_languages": ["javascript", "shell", "typescript"],
        "python_v1_modified": False, "silent_concatenation_performed": False,
        "combined_count_if_explicitly_merged": mg2b_v1_report["flow_count"] + len(flow_rows),
        "compatibility": "MG2B v1 remains immutable; MG2B multilingual v2 is a separately versioned non-Python delta.",
    }
    quality = _quality_report(validation, coverage, limitations)

    output.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(flow_rows, schema=FLOW_SCHEMA), output / "flow_candidates.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(evidence_rows, schema=EVIDENCE_SCHEMA), output / "flow_evidence.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(edges, schema=EDGE_SCHEMA), output / "flow_edges.parquet", compression="zstd")
    _write_csv(output / "flow_coverage.csv", coverage, FILE_COVERAGE_COLUMNS)
    _write_csv(output / "language_flow_coverage.csv", language_coverage, LANGUAGE_COVERAGE_COLUMNS)
    _write_csv(output / "flow_status_distribution.csv", status_distribution, DISTRIBUTION_COLUMNS)
    _write_csv(output / "source_sink_type_distribution.csv", pair_distribution, DISTRIBUTION_COLUMNS)
    _write_csv(output / "analysis_limitations.csv", limitation_rows, LIMITATION_COLUMNS)
    _write_csv(output / "flow_review_queue.csv", review, REVIEW_QUEUE_COLUMNS)
    _write_json(output / "mg2b_v1_v2_comparison.json", comparison)
    (output / "scientific_quality_report.md").write_text(quality, encoding="utf-8")

    source_artifacts = {
        "mg1_manifest": _artifact(mg1_dir / "graph_manifest.json"),
        "mg1_graph_nodes": _artifact(mg1_dir / "graph_nodes.parquet"),
        "mg1_graph_edges": _artifact(mg1_dir / "graph_edges.parquet"),
        "mg1_callsites": _artifact(mg1_dir / "callsites.parquet"),
        "mg1_file_coverage": _artifact(mg1_dir / "file_coverage.parquet"),
        "mg2a_manifest": _artifact(mg2a_dir / "operation_manifest.json"),
        "mg2a_operations": _artifact(mg2a_dir / "operations.parquet"),
        "canonical_archive": {**_artifact(archive_path), "size_bytes": archive_path.stat().st_size},
        "p1_file_features": _artifact(p1_path),
        "mg2b_v1_manifest": _artifact(mg2b_v1_dir / "dataflow_manifest.json"),
        "mg2b_v1_flows": _artifact(mg2b_v1_dir / "dataflow_candidates.parquet"),
    }
    output_artifacts = {name: {"sha256": sha256_file(output / name), "size_bytes": (output / name).stat().st_size} for name in ARTIFACT_NAMES}
    manifest = {
        "schema_version": MG2B_MULTILANG_SCHEMA_VERSION,
        "rule_version": MG2B_MULTILANG_RULE_VERSION,
        "tool": {"name": "kltn-auditor-mg2b-multilang", "version": MG2B_MULTILANG_TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {"mg1_multilang": str(mg1_dir), "mg2a_multilang": str(mg2a_dir), "mg2b_python_v1": str(mg2b_v1_dir)},
        "source_artifacts": source_artifacts, "output_artifacts": output_artifacts,
        "git": _git_state(Path.cwd()),
        "environment": {"python": platform.python_version(), "platform": platform.platform(), "pyarrow": pa.__version__},
        "parser_dependency_versions": mg2a_manifest.get("parser_dependency_versions", {}),
        "analysis_budgets": budgets,
        "analysis_scope": "non_python_intraprocedural_per_file_static_tree_sitter",
        "artifact_counts": {"flow_candidates": len(flow_rows), "flow_evidence": len(evidence_rows), "flow_edges": len(edges), "review_queue": len(review)},
        "flow_counts_by_language": validation["flow_counts_by_language"],
        "flow_status_counts": validation["flow_status_counts"],
        "source_type_counts": validation["source_type_counts"],
        "sink_type_counts": validation["sink_type_counts"],
        "source_sink_type_counts": validation["source_sink_type_counts"],
        "coverage_denominators": {"input_case_count": int(mg2a_manifest["case_count"]), "selected_file_coverage_count": len(coverage), "input_operation_count": len(operations), "selected_operation_count": sum(len(rows) for rows in operations_by_file.values())},
        "runtime": {"wall_seconds": time.perf_counter() - started, "peak_python_memory_bytes": peak_memory, "memory_observation": "tracemalloc peak covers analysis/build after input validation"},
        "scope_limitations": ["intraprocedural_only", "per_file_only", "no_implicit_flows", "no_general_alias_analysis", "no_general_interprocedural_or_callback_flow", "incomplete_shell_expansion_semantics"],
        "input_validation": {"mg1": mg1_report["status"], "mg2a": mg2a_report["status"], "mg2b_v1": mg2b_v1_report["status"]},
        "validation_status": validation["status"],
        "contains_runtime_behavior": False, "contains_malicious_labels": False,
        "contains_predicted_risk_edges": False, "not_observed_is_proof_of_safety": False,
        "mg2b_v1_modified": False, "mg3_regenerated": False,
    }
    _write_json(output / "flow_manifest.json", manifest)
    _write_json(output / "flow_validation.json", validation)
    return {
        "output_dir": str(output), "flow_count": len(flow_rows),
        "flow_counts_by_language": validation["flow_counts_by_language"],
        "flow_status_counts": validation["flow_status_counts"],
        "validation_status": validation["status"],
        "runtime_seconds": manifest["runtime"]["wall_seconds"],
        "peak_python_memory_bytes": peak_memory,
    }

