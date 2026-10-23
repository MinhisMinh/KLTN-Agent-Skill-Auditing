"""Build the safe, deterministic MG1 multilingual structural graph v2."""
from __future__ import annotations

import csv
import hashlib
import json
import platform
import time
import zipfile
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
from .mg1_language_registry import LanguageRegistry
from .mg1_multilang_contracts import (
    CALLSITE_SCHEMA,
    CASE_COVERAGE_COLUMNS,
    FILE_COVERAGE_SCHEMA,
    LANGUAGE_COVERAGE_COLUMNS,
    MG1_MULTILANG_AST_SCHEMA_VERSION,
    MG1_MULTILANG_CALLSITE_SCHEMA_VERSION,
    MG1_MULTILANG_GRAPH_SCHEMA_VERSION,
    MG1_MULTILANG_OPERATION_CATALOG_VERSION,
    MG1_MULTILANG_TOOL_VERSION,
)
from .mg1_multilang_operations import callsite_row
from .p1_adapter import P1SchemaError, sha256_file
from .validation import validate_graph_directory, validate_graph_rows


P1_MULTILANG_FILE_COLUMNS = (
    "case_id",
    "archive_path",
    "relative_path",
    "extension",
    "size_bytes",
    "sha256",
    "decode_status",
)
_SHEBANG_CANDIDATE_EXTENSIONS = frozenset({"", ".bash", ".command"})


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _write_csv(path: Path, rows: list[dict[str, Any]], columns: tuple[str, ...]) -> None:
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns))
        writer.writeheader()
        writer.writerows(rows)


def _load_mg0(mg0_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    validate_graph_directory(mg0_dir)
    manifest = json.loads((mg0_dir / "graph_manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema_version") != "mg0_graph_v1":
        raise ValueError("MG1 multilingual v2 requires an immutable MG0 graph")
    return (
        pq.read_table(mg0_dir / "graph_nodes.parquet").to_pylist(),
        pq.read_table(mg0_dir / "graph_edges.parquet").to_pylist(),
        manifest,
    )


def _load_p1_files(p1_dir: Path, selected_cases: set[str]) -> list[dict[str, Any]]:
    path = p1_dir / "file_features.parquet"
    if not path.is_file():
        raise FileNotFoundError(path)
    schema = pq.ParquetFile(path).schema_arrow
    missing = [name for name in P1_MULTILANG_FILE_COLUMNS if name not in schema.names]
    if missing:
        raise P1SchemaError("file_features.parquet is missing MG1 v2 columns: " + ", ".join(missing))
    rows = pq.read_table(path, columns=list(P1_MULTILANG_FILE_COLUMNS)).to_pylist()
    selected = sorted(
        (row for row in rows if str(row["case_id"]) in selected_cases),
        key=lambda row: (str(row["case_id"]), str(row["relative_path"])),
    )
    keys = [(str(row["case_id"]), str(row["relative_path"])) for row in selected]
    if len(keys) != len(set(keys)):
        raise P1SchemaError("file_features.parquet has duplicate selected file keys")
    return selected


def _expected_archive_hash(p1_dir: Path) -> tuple[Path, str]:
    path = p1_dir / "dataset_manifest.json"
    value = json.loads(path.read_text(encoding="utf-8"))
    expected = value.get("inputs", {}).get("archive_sha256")
    if not isinstance(expected, str) or len(expected) != 64:
        raise ValueError("P1 dataset manifest has no valid archive SHA-256")
    return path, expected


def _node_for_entity(
    *,
    case_id: str,
    relative_path: str,
    file_sha256: str,
    parser_name: str,
    parser_version: str,
    language_id: str,
    parse_status: str,
    ordinal: int,
    entity: Any,
) -> dict[str, Any]:
    span = entity.span
    node_id = versioned_stable_id(
        MG1_MULTILANG_AST_SCHEMA_VERSION,
        "node",
        case_id=case_id,
        relative_path=relative_path,
        file_sha256=file_sha256,
        language_id=language_id,
        parser_name=parser_name,
        parser_version=parser_version,
        native_ast_kind=entity.native_kind,
        normalized_kind=entity.normalized_kind.value,
        ordinal=ordinal,
        line_start=span.line_start,
        column_start=span.column_start,
    )
    attributes = {
        "language_id": language_id,
        "parser_name": parser_name,
        "parser_version": parser_version,
        "ast_kind": entity.native_kind,
        "native_ast_kind": entity.native_kind,
        "normalized_kind": entity.normalized_kind.value,
        "line_start": span.line_start,
        "line_end": span.line_end,
        "column_start": span.column_start,
        "column_end": span.column_end,
        "span_status": "available" if span.column_start is not None else "file_extent",
        "syntactic_symbol": entity.syntactic_symbol,
        "resolution_status": entity.resolution_status,
        "static_analysis_status": parse_status,
        "evidence_level": ProvenanceLevel.STATIC_STRUCTURE.value,
        **entity.details,
    }
    return {
        "node_id": node_id,
        "case_id": case_id,
        "node_type": NodeType.AST_ENTITY.value,
        "relative_path": relative_path,
        "attributes_json": versioned_attributes(MG1_MULTILANG_AST_SCHEMA_VERSION, **attributes),
        "evidence_ref": f"p1:file-sha256:{file_sha256}:L{span.line_start}-L{span.line_end}",
    }


def _edge(
    *,
    edge_type: EdgeType,
    case_id: str,
    source_node_id: str,
    target_node_id: str,
    evidence_ref: str,
) -> dict[str, Any]:
    semantics = "file_to_language_root" if edge_type == EdgeType.FILE_HAS_AST_ROOT else "nearest_retained_syntax_ancestor"
    return {
        "edge_id": versioned_stable_id(
            MG1_MULTILANG_AST_SCHEMA_VERSION,
            "edge",
            case_id=case_id,
            edge_type=edge_type.value,
            source_node_id=source_node_id,
            target_node_id=target_node_id,
            evidence_ref=evidence_ref,
        ),
        "case_id": case_id,
        "source_node_id": source_node_id,
        "target_node_id": target_node_id,
        "edge_type": edge_type.value,
        "evidence_ref": evidence_ref,
        "provenance_level": ProvenanceLevel.STATIC_STRUCTURE.value,
        "attributes_json": versioned_attributes(
            MG1_MULTILANG_AST_SCHEMA_VERSION,
            relationship_semantics=semantics,
        ),
    }


def _python_v1_comparison(
    mg1_v1_dir: Path | None,
    ast_nodes: list[dict[str, Any]],
) -> dict[str, Any]:
    if mg1_v1_dir is None:
        return {"status": "not_requested"}
    mg1_v1_dir = mg1_v1_dir.expanduser().resolve()
    validate_graph_directory(mg1_v1_dir)
    v1_manifest = json.loads((mg1_v1_dir / "graph_manifest.json").read_text(encoding="utf-8"))
    if v1_manifest.get("schema_version") != "mg1_graph_v1":
        raise ValueError("--mg1-v1-dir must reference mg1_graph_v1")
    v1_counts: Counter[str] = Counter()
    parquet = pq.ParquetFile(mg1_v1_dir / "graph_nodes.parquet")
    for batch in parquet.iter_batches(columns=["node_type", "attributes_json"], batch_size=32768):
        for row in batch.to_pylist():
            if row["node_type"] == NodeType.AST_ENTITY.value:
                attributes = json.loads(str(row["attributes_json"]))
                v1_counts[str(attributes.get("ast_kind"))] += 1
    v2_counts: Counter[str] = Counter()
    invalid_span_count = 0
    for row in ast_nodes:
        attributes = json.loads(str(row["attributes_json"]))
        if attributes.get("language_id") != "python":
            continue
        v2_counts[str(attributes.get("native_ast_kind"))] += 1
        if int(attributes["line_end"]) < int(attributes["line_start"]):
            invalid_span_count += 1
    counts_match = v1_counts == v2_counts
    return {
        "status": "exact_retained_kind_count_parity" if counts_match and not invalid_span_count else "regression_detected",
        "comparison_scope": "aggregate retained native-kind counts and span validity; IDs intentionally differ by schema version",
        "v1_manifest_sha256": sha256_file(mg1_v1_dir / "graph_manifest.json"),
        "v1_python_entity_count": sum(v1_counts.values()),
        "v2_python_entity_count": sum(v2_counts.values()),
        "native_kind_counts_match": counts_match,
        "invalid_v2_span_count": invalid_span_count,
        "v1_native_kind_counts": dict(sorted(v1_counts.items())),
        "v2_native_kind_counts": dict(sorted(v2_counts.items())),
    }


def _coverage_tables(
    file_rows: list[dict[str, Any]],
    case_ids: set[str],
    callsites: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    calls_by_case = Counter(str(row["case_id"]) for row in callsites)
    per_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    per_language: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in file_rows:
        per_case[str(row["case_id"])].append(row)
        per_language[(str(row["language_id"] or "unsupported"), str(row["extension"]))].append(row)

    budget_statuses = {"source_size_limit", "time_budget_exceeded", "parsed_entity_limit_exceeded", "parsed_depth_limit_exceeded"}
    parsed_statuses = {"parsed", "parsed_entity_limit_exceeded", "parsed_depth_limit_exceeded"}
    cases: list[dict[str, Any]] = []
    for case_id in sorted(case_ids):
        rows = per_case[case_id]
        parsed = sum(row["parse_status"] in parsed_statuses for row in rows)
        cases.append(
            {
                "case_id": case_id,
                "total_file_count": len(rows),
                "eligible_file_count": sum(bool(row["eligible"]) for row in rows),
                "parsed_file_count": parsed,
                "parse_error_file_count": sum(row["parse_status"] == "parse_error" for row in rows),
                "unsupported_file_count": sum(row["parse_status"] == "unsupported" for row in rows),
                "decode_failure_file_count": sum(row["parse_status"] == "decode_failure" for row in rows),
                "budget_exceeded_file_count": sum(row["parse_status"] in budget_statuses for row in rows),
                "structural_entity_count": sum(int(row["entity_count"]) for row in rows),
                "structural_edge_count": sum(int(row["structural_edge_count"]) for row in rows),
                "callsite_count": calls_by_case[case_id],
                "has_structural_coverage": parsed > 0,
            }
        )
    languages: list[dict[str, Any]] = []
    for (language_id, extension), rows in sorted(per_language.items()):
        cases_for_group = {str(row["case_id"]) for row in rows}
        parsed_cases = {
            str(row["case_id"]) for row in rows if row["parse_status"] in parsed_statuses
        }
        languages.append(
            {
                "language_id": language_id,
                "extension": extension,
                "total_file_count": len(rows),
                "eligible_file_count": sum(bool(row["eligible"]) for row in rows),
                "parsed_file_count": sum(row["parse_status"] in parsed_statuses for row in rows),
                "parse_error_file_count": sum(row["parse_status"] == "parse_error" for row in rows),
                "unsupported_file_count": sum(row["parse_status"] == "unsupported" for row in rows),
                "decode_failure_file_count": sum(row["parse_status"] == "decode_failure" for row in rows),
                "budget_exceeded_file_count": sum(row["parse_status"] in budget_statuses for row in rows),
                "structural_entity_count": sum(int(row["entity_count"]) for row in rows),
                "structural_edge_count": sum(int(row["structural_edge_count"]) for row in rows),
                "case_count": len(cases_for_group),
                "parsed_case_count": len(parsed_cases),
            }
        )
    summary = {
        "total_file_count": len(file_rows),
        "eligible_file_count": sum(bool(row["eligible"]) for row in file_rows),
        "parsed_file_count": sum(row["parse_status"] in parsed_statuses for row in file_rows),
        "parse_status_counts": dict(sorted(Counter(str(row["parse_status"]) for row in file_rows).items())),
        "case_count": len(case_ids),
        "cases_with_structural_coverage": sum(bool(row["has_structural_coverage"]) for row in cases),
        "cases_without_structural_coverage": sum(not bool(row["has_structural_coverage"]) for row in cases),
        "structural_entity_count": sum(int(row["entity_count"]) for row in file_rows),
        "structural_edge_count": sum(int(row["structural_edge_count"]) for row in file_rows),
        "callsite_count": len(callsites),
    }
    return cases, languages, summary


def build_mg1_multilang_graph(
    *,
    mg0_dir: Path,
    p1_dir: Path,
    archive_path: Path,
    output_dir: Path,
    mg1_v1_dir: Path | None = None,
    max_entities_per_file: int = 10_000,
    max_source_bytes: int = 16_777_216,
    max_ast_depth: int = 512,
    max_parse_millis: int = 5_000,
    protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    for name, value in {
        "max_entities_per_file": max_entities_per_file,
        "max_source_bytes": max_source_bytes,
        "max_ast_depth": max_ast_depth,
        "max_parse_millis": max_parse_millis,
    }.items():
        if value <= 0:
            raise ValueError(f"--{name.replace('_', '-')} must be positive")
    started = time.perf_counter()
    mg0_dir = mg0_dir.expanduser().resolve()
    p1_dir = p1_dir.expanduser().resolve()
    archive_path = archive_path.expanduser().resolve()
    protected = (
        protected_dataset_root.expanduser().resolve()
        if protected_dataset_root is not None
        else (Path.cwd() / "Project" / "Dataset").resolve()
    )
    output_dir = _check_output_path(output_dir, protected, p1_dir)
    if not archive_path.is_file():
        raise FileNotFoundError(archive_path)

    base_nodes, base_edges, base_manifest = _load_mg0(mg0_dir)
    case_ids = {
        str(row["case_id"]) for row in base_nodes if row["node_type"] == NodeType.SKILL.value
    }
    file_nodes = {
        (str(row["case_id"]), str(row["relative_path"])): row
        for row in base_nodes
        if row["node_type"] == NodeType.FILE.value
    }
    p1_files = _load_p1_files(p1_dir, case_ids)
    p1_keys = {(str(row["case_id"]), str(row["relative_path"])) for row in p1_files}
    if p1_keys != set(file_nodes):
        raise ValueError("MG0/P1 selected file keys disagree")

    p1_manifest_path, expected_archive_hash = _expected_archive_hash(p1_dir)
    observed_archive_hash = sha256_file(archive_path)
    if observed_archive_hash != expected_archive_hash:
        raise ValueError("canonical archive SHA-256 does not match P1 metadata")

    registry = LanguageRegistry()
    ast_nodes: list[dict[str, Any]] = []
    ast_edges: list[dict[str, Any]] = []
    callsites: list[dict[str, Any]] = []
    file_coverage: list[dict[str, Any]] = []
    with zipfile.ZipFile(archive_path, "r") as archive:
        archive_names = Counter(info.filename for info in archive.infolist())
        for row in p1_files:
            case_id = str(row["case_id"])
            relative_path = str(row["relative_path"])
            extension = str(row["extension"] or "").casefold()
            size_bytes = int(row["size_bytes"])
            direct = registry.select(extension)
            selection = direct
            data: bytes | None = None
            archive_member = str(row["archive_path"])
            if selection is None and extension in _SHEBANG_CANDIDATE_EXTENSIONS and row["decode_status"] == "decoded":
                if archive_names[archive_member] != 1:
                    raise ValueError(f"expected one archive member for {case_id}/{relative_path}")
                info = archive.getinfo(archive_member)
                if info.file_size != size_bytes:
                    raise ValueError(f"archive size mismatch for {case_id}/{relative_path}")
                with archive.open(info, "r") as handle:
                    prefix = handle.read(512)
                selection = registry.select(extension, prefix)
            if selection is None:
                file_coverage.append(
                    {
                        "case_id": case_id,
                        "relative_path": relative_path,
                        "extension": extension,
                        "language_id": None,
                        "detection_method": None,
                        "eligible": False,
                        "parser_name": None,
                        "parser_version": None,
                        "parse_status": "unsupported",
                        "source_size_bytes": size_bytes,
                        "entity_count": 0,
                        "structural_edge_count": 0,
                        "max_observed_depth": 0,
                        "parse_elapsed_ms": None,
                        "error_type": None,
                    }
                )
                continue
            parser = selection.parser
            status = "decode_failure" if row["decode_status"] != "decoded" else None
            if status is None and size_bytes > max_source_bytes:
                status = "source_size_limit"
            result = None
            file_node = file_nodes[(case_id, relative_path)]
            if status is None:
                if archive_names[archive_member] != 1:
                    raise ValueError(f"expected one archive member for {case_id}/{relative_path}")
                info = archive.getinfo(archive_member)
                if info.file_size != size_bytes:
                    raise ValueError(f"archive size mismatch for {case_id}/{relative_path}")
                data = archive.read(archive_member)
                if hashlib.sha256(data).hexdigest() != str(row["sha256"]):
                    raise ValueError(f"archive hash mismatch for {case_id}/{relative_path}")
                result = parser.parse(
                    data,
                    max_entities=max_entities_per_file,
                    max_depth=max_ast_depth,
                    max_parse_millis=max_parse_millis,
                )
                status = result.parse_status
            file_node_rows: list[dict[str, Any]] = []
            file_edge_rows: list[dict[str, Any]] = []
            if result is not None and result.is_structurally_available:
                for ordinal, entity in enumerate(result.entities):
                    file_node_rows.append(
                        _node_for_entity(
                            case_id=case_id,
                            relative_path=relative_path,
                            file_sha256=str(row["sha256"]),
                            parser_name=result.parser_name,
                            parser_version=result.parser_version,
                            language_id=result.language_id,
                            parse_status=result.parse_status,
                            ordinal=ordinal,
                            entity=entity,
                        )
                    )
                for ordinal, entity in enumerate(result.entities):
                    target = file_node_rows[ordinal]
                    if entity.parent_index is None:
                        source_id = str(file_node["node_id"])
                        edge_type = EdgeType.FILE_HAS_AST_ROOT
                    else:
                        source_id = str(file_node_rows[entity.parent_index]["node_id"])
                        edge_type = EdgeType.AST_CONTAINS_ENTITY
                    file_edge_rows.append(
                        _edge(
                            edge_type=edge_type,
                            case_id=case_id,
                            source_node_id=source_id,
                            target_node_id=str(target["node_id"]),
                            evidence_ref=str(target["evidence_ref"]),
                        )
                    )
                    call = callsite_row(
                        case_id=case_id,
                        relative_path=relative_path,
                        ast_entity_id=str(target["node_id"]),
                        language_id=result.language_id,
                        entity=entity,
                        evidence_ref=str(target["evidence_ref"]),
                    )
                    if call is not None:
                        callsites.append(call)
                ast_nodes.extend(file_node_rows)
                ast_edges.extend(file_edge_rows)
            file_coverage.append(
                {
                    "case_id": case_id,
                    "relative_path": relative_path,
                    "extension": extension,
                    "language_id": parser.language_id,
                    "detection_method": selection.detection_method,
                    "eligible": True,
                    "parser_name": parser.parser_name,
                    "parser_version": parser.parser_version,
                    "parse_status": status,
                    "source_size_bytes": size_bytes,
                    "entity_count": len(file_node_rows),
                    "structural_edge_count": len(file_edge_rows),
                    "max_observed_depth": result.max_observed_depth if result else 0,
                    "parse_elapsed_ms": result.elapsed_ms if result else None,
                    "error_type": result.error_type if result else None,
                }
            )

    nodes = [*base_nodes, *ast_nodes]
    edges = [*base_edges, *ast_edges]
    node_rank = {item.value: index for index, item in enumerate(NodeType)}
    edge_rank = {item.value: index for index, item in enumerate(EdgeType)}
    nodes.sort(key=lambda item: (str(item["case_id"]), node_rank[str(item["node_type"])], str(item["node_id"])))
    edges.sort(
        key=lambda item: (
            str(item["case_id"]),
            edge_rank[str(item["edge_type"])],
            str(item["source_node_id"]),
            str(item["target_node_id"]),
        )
    )
    callsites.sort(key=lambda item: (str(item["case_id"]), str(item["relative_path"]), int(item["line_start"]), int(item["column_start"] or -1), str(item["callsite_id"])))
    file_coverage.sort(key=lambda item: (str(item["case_id"]), str(item["relative_path"])))
    case_coverage, language_coverage, coverage_summary = _coverage_tables(file_coverage, case_ids, callsites)
    python_comparison = _python_v1_comparison(mg1_v1_dir, ast_nodes)
    if python_comparison.get("status") == "regression_detected":
        raise ValueError("MG1 v2 Python retained-kind counts regress from MG1 v1")

    expected_counts = dict(base_manifest["expected_graph_counts"])
    expected_counts.update(
        {
            "ASTEntity": len(ast_nodes),
            "FILE_HAS_AST_ROOT": sum(edge["edge_type"] == EdgeType.FILE_HAS_AST_ROOT.value for edge in ast_edges),
            "AST_CONTAINS_ENTITY": sum(edge["edge_type"] == EdgeType.AST_CONTAINS_ENTITY.value for edge in ast_edges),
        }
    )
    validation = validate_graph_rows(
        nodes,
        edges,
        expected_counts=expected_counts,
        schema_version=MG1_MULTILANG_GRAPH_SCHEMA_VERSION,
    )
    validation["coverage_summary"] = coverage_summary
    validation["callsite_count"] = len(callsites)
    validation["python_v1_comparison_status"] = python_comparison.get("status")
    if validation["status"] != "valid":
        raise ValueError("MG1 v2 graph failed construction validation: " + "; ".join(validation["errors"]))

    output_dir.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(nodes, schema=NODE_SCHEMA), output_dir / "graph_nodes.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(edges, schema=EDGE_SCHEMA), output_dir / "graph_edges.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(file_coverage, schema=FILE_COVERAGE_SCHEMA), output_dir / "file_coverage.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(callsites, schema=CALLSITE_SCHEMA), output_dir / "callsites.parquet", compression="zstd")
    _write_csv(output_dir / "case_coverage.csv", case_coverage, CASE_COVERAGE_COLUMNS)
    _write_csv(output_dir / "language_coverage.csv", language_coverage, LANGUAGE_COVERAGE_COLUMNS)
    _write_json(output_dir / "parser_registry.json", registry.manifest())
    _write_json(output_dir / "python_v1_comparison.json", python_comparison)
    _write_json(
        output_dir / "mg2a_callsite_contract.json",
        {
            "schema_version": MG1_MULTILANG_CALLSITE_SCHEMA_VERSION,
            "operation_catalog_version": MG1_MULTILANG_OPERATION_CATALOG_VERSION,
            "table": "callsites.parquet",
            "columns": CALLSITE_SCHEMA.names,
            "join_keys": ["case_id", "relative_path", "ast_entity_id"],
            "label_fields_included": False,
            "semantic_boundary": "syntactic candidates only; no runtime callee resolution",
            "flow_analysis": {
                "python": "external MG2B v1 artifact; not regenerated",
                "shell": "NOT_SUPPORTED",
                "javascript": "NOT_SUPPORTED",
                "typescript": "NOT_SUPPORTED",
                "structured_config": "NOT_APPLICABLE",
            },
        },
    )

    artifact_names = (
        "graph_nodes.parquet",
        "graph_edges.parquet",
        "file_coverage.parquet",
        "callsites.parquet",
        "case_coverage.csv",
        "language_coverage.csv",
        "parser_registry.json",
        "python_v1_comparison.json",
        "mg2a_callsite_contract.json",
    )
    manifest = {
        "schema_version": MG1_MULTILANG_GRAPH_SCHEMA_VERSION,
        "ast_schema_version": MG1_MULTILANG_AST_SCHEMA_VERSION,
        "callsite_schema_version": MG1_MULTILANG_CALLSITE_SCHEMA_VERSION,
        "tool": {"name": "kltn-auditor-mg1-multilang", "version": MG1_MULTILANG_TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {"mg0_graph": str(mg0_dir), "p1_artifacts": str(p1_dir)},
        "source_artifacts": {
            "canonical_archive": {"path": str(archive_path), "sha256": observed_archive_hash, "size_bytes": archive_path.stat().st_size},
            "mg0_manifest": {"path": str(mg0_dir / "graph_manifest.json"), "sha256": sha256_file(mg0_dir / "graph_manifest.json")},
            "mg0_graph_nodes": {"path": str(mg0_dir / "graph_nodes.parquet"), "sha256": sha256_file(mg0_dir / "graph_nodes.parquet")},
            "mg0_graph_edges": {"path": str(mg0_dir / "graph_edges.parquet"), "sha256": sha256_file(mg0_dir / "graph_edges.parquet")},
            "p1_dataset_manifest": {"path": str(p1_manifest_path), "sha256": sha256_file(p1_manifest_path)},
            "p1_file_features": {"path": str(p1_dir / "file_features.parquet"), "sha256": sha256_file(p1_dir / "file_features.parquet")},
        },
        "run_options": {
            "case_selection": "inherited_from_mg0",
            "selected_case_count": len(case_ids),
            "max_entities_per_file": max_entities_per_file,
            "max_source_bytes": max_source_bytes,
            "max_ast_depth": max_ast_depth,
            "max_parse_millis": max_parse_millis,
            "shebang_candidate_extensions": sorted(_SHEBANG_CANDIDATE_EXTENSIONS),
        },
        "environment": {"python": platform.python_version(), "platform": platform.platform(), "pyarrow": pa.__version__},
        "coverage_summary": coverage_summary,
        "expected_graph_counts": expected_counts,
        "contains_predicted_risk_edges": False,
        "contains_behavioral_edges": False,
        "contains_benchmark_labels": False,
        "mg2b_v1_modified": False,
        "mg3_regenerated": False,
        "runtime": {
            "wall_seconds": time.perf_counter() - started,
            "peak_python_memory_bytes": None,
            "memory_observation": "not instrumented; artifact sizes and row counts are recorded",
        },
        "output_artifacts": {
            name: {"sha256": sha256_file(output_dir / name), "size_bytes": (output_dir / name).stat().st_size}
            for name in artifact_names
        },
        "validation_status": "valid",
    }
    _write_json(output_dir / "graph_manifest.json", manifest)
    _write_json(output_dir / "mg1_multilang_validation.json", validation)
    return {
        "status": "valid",
        "schema_version": MG1_MULTILANG_GRAPH_SCHEMA_VERSION,
        "output_dir": str(output_dir),
        "coverage_summary": coverage_summary,
        "python_v1_comparison": python_comparison,
        "runtime_seconds": manifest["runtime"]["wall_seconds"],
    }
